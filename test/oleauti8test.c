/*===========================================================================
  oleauti8test.c -- on-target comparative test of Windows XP's 64-bit integer
                    OLE Automation (VT_I8 / VT_UI8) and SetOaNoCache on
                    Windows 2000 + ExWrapper (modules/exoleaut).

  HOW IT COMPARES
  ---------------
  Windows XP SP3's own oleaut32.dll (5.1.2600.5512) loads on Windows 2000 +
  ExWrapper under another file name: every function it imports exists there.
  So this program loads it as XPOLEAUT.DLL from its own folder (test lab
  only -- never committed or shipped) next to the system's oleaut32 (the
  augmented one, which leads to ExOleaut), runs every case through both, and
  compares the two results. Both run in the same process on the same
  machine, so both see the same locale data: any difference is a difference
  of implementation.

  WHAT IT COVERS (one report section each)
    A  routing: XP's ordinals and names lead to the same routine in the
       system's oleaut32; the redirected exports lead to ExOleaut and the
       genuine routines are still at the aliases 1100..1122;
    B  every conversion entry point XP added, with boundary, rounding,
       overflow and invalid inputs;
    C  VariantChangeTypeEx: every source type to VT_I8/VT_UI8, VT_I8/VT_UI8
       to every target type, references (VT_BYREF, VT_BYREF|VT_VARIANT),
       objects (IDispatch value properties), locales and flags, in-place
       conversion, and destinations that hold a 64-bit value;
    D  VariantClear / VariantCopy / VariantCopyInd with 64-bit values,
       arrays of them and arrays of VARIANTs holding them;
    E  SafeArrays of VT_I8 / VT_UI8 / VT_INT_PTR / VT_UINT_PTR and arrays of
       VARIANTs holding 64-bit values: creation, elements, copy, redim,
       destruction; and the vectors of every element type (the type each
       records, through both vector creators and SafeArrayCopy);
    F  the five XP defects ExOleaut corrects (exoleaut_int64.c): checked
       against the correct values, XP's shown for information; and, as
       references, what Windows 2000's own oleaut32 answers for the same
       request in a type it has always had (VarI4FromCy, VarBstrFromI4);
    G  SetOaNoCache (ordinal 327) and the BSTR routines once it is on;
    H  DispCallFunc with 64-bit integer arguments and results (functions,
       methods, both calling conventions, every result kind, the refusals).
  The inputs of section F are kept out of the comparisons of B and C.

  OUTPUT
    OLEI8RPT.TXT next to the program: one line per case,
        SAME <case> <result>                both agree
        DIFF <case> XP=<result> EX=<result> they differ (a failure)
        EX   <case> <result>                no XP DLL to compare with
        CHECK PASS|FAIL <case> EX=... expected=... XP(defect)=... | XP=...
    and "OLEAUTI8: ..." summary lines on the console and COM1, ending with
        OLEAUTI8: PASS | FAIL | NOREF (no XPOLEAUT.DLL found)
    The exit code is the number of failures.

  Paths come from the program's own location (GetModuleFileName); nothing
  depends on the Windows folder or the language edition.
===========================================================================*/
#include "excore.h"
#include "../modules/exoleaut/exoleaut_private.h"

/* The compiler references _fltused from any program that handles floating
   point; with no C run-time the marker is defined here. */
int _fltused = 0x9875;

__declspec(dllimport) HANDLE  WINAPI CreateFileW(LPCWSTR, DWORD, DWORD, PVOID, DWORD, DWORD, HANDLE);
__declspec(dllimport) BOOL    WINAPI WriteFile(HANDLE, LPCVOID, DWORD, PDWORD, PVOID);
__declspec(dllimport) BOOL    WINAPI CloseHandle(HANDLE);
__declspec(dllimport) HANDLE  WINAPI GetStdHandle(DWORD);
__declspec(dllimport) VOID    WINAPI ExitProcess(UINT);
__declspec(dllimport) HMODULE WINAPI GetModuleHandleW(LPCWSTR);
__declspec(dllimport) HMODULE WINAPI LoadLibraryW(LPCWSTR);
__declspec(dllimport) FARPROC WINAPI GetProcAddress(HMODULE, LPCSTR);
__declspec(dllimport) DWORD   WINAPI GetModuleFileNameW(HMODULE, LPWSTR, DWORD);
__declspec(dllimport) VOID    WINAPI Sleep(DWORD);

#define GENERIC_WRITE        0x40000000UL
#define CREATE_ALWAYS        2UL
#define OPEN_EXISTING        3UL
#define FILE_SHARE_READ      1UL
#define E_NOINTERFACE        ((HRESULT)0x80004002L)
#define E_NOTIMPL            ((HRESULT)0x80004001L)
#define DISP_E_UNKNOWNNAME   ((HRESULT)0x80020006L)
#define DISP_E_MEMBERNOTFOUND ((HRESULT)0x80020003L)
#define VT_INT_PTR           37
#define VT_UINT_PTR          38
#define LCID_ENGLISH_US      0x0409
#define LCID_GERMAN          0x0407
#define LCID_FRENCH          0x040C
#define LCID_JAPANESE        0x0411
#define LCID_RUSSIAN         0x0419

/*===========================================================================
  Output: the report file, and summary lines on the console and COM1.
===========================================================================*/
static HANDLE g_report = INVALID_HANDLE_VALUE;
static int g_cases, g_same, g_differences, g_checks, g_checkFailures;

static DWORD TextLength(const char *text) { DWORD length = 0; while (text[length] != 0) length++; return length; }

static BOOL SameBytes(const void *first, const void *second, DWORD count)
{
    const BYTE *a = (const BYTE *)first, *b = (const BYTE *)second;
    while (count-- != 0) if (*a++ != *b++) return FALSE;
    return TRUE;
}

static ULONG WideLength(const WCHAR *text) { ULONG length = 0; while (text[length] != 0) length++; return length; }

static void WriteReport(const char *text)
{
    DWORD written;
    if (g_report != INVALID_HANDLE_VALUE) WriteFile(g_report, text, TextLength(text), &written, NULL);
}

/* One summary line to the console and to COM1 (opened per line, never
   held, as the other on-target tests do). */
static void Summary(const char *text)
{
    static const WCHAR serialPort[] = { 'C','O','M','1', 0 };
    HANDLE port = INVALID_HANDLE_VALUE;
    DWORD written;
    int attempt;
    WriteFile(GetStdHandle((DWORD)-11), text, TextLength(text), &written, NULL);
    WriteFile(GetStdHandle((DWORD)-11), "\r\n", 2, &written, NULL);
    for (attempt = 0; attempt < 25 && port == INVALID_HANDLE_VALUE; attempt++) {
        port = CreateFileW(serialPort, GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL);
        if (port == INVALID_HANDLE_VALUE) Sleep(4);
    }
    if (port != INVALID_HANDLE_VALUE) {
        WriteFile(port, text, TextLength(text), &written, NULL);
        WriteFile(port, "\r\n", 2, &written, NULL);
        CloseHandle(port);
    }
    WriteReport(text);
    WriteReport("\r\n");
}

/*---------------------------------------------------------------------------
  Text building (no C run-time).
---------------------------------------------------------------------------*/
#define TEXT_CAPACITY 4096
typedef struct _TEXT { char data[TEXT_CAPACITY]; int length; } TEXT;
/* Texts are static in each function (this program is single-threaded and
   no function holding one re-enters itself), which keeps every stack frame
   small: there is no C run-time to probe a large one (__chkstk). */

static void Reset(TEXT *text) { text->length = 0; text->data[0] = 0; }

static void Add(TEXT *text, const char *piece)
{
    while (*piece != 0 && text->length < TEXT_CAPACITY - 1) text->data[text->length++] = *piece++;
    text->data[text->length] = 0;
}

static void AddCharacter(TEXT *text, char character)
{
    if (text->length < TEXT_CAPACITY - 1) text->data[text->length++] = character;
    text->data[text->length] = 0;
}

static void AddHex(TEXT *text, ULONGLONG value, int digits)
{
    static const char hexDigits[] = "0123456789ABCDEF";
    int shift;
    for (shift = (digits - 1) * 4; shift >= 0; shift -= 4) AddCharacter(text, hexDigits[(value >> shift) & 0xF]);
}

static void AddDecimal(TEXT *text, ULONG value)
{
    char digits[12];
    int position = 11;
    digits[position] = 0;
    do { digits[--position] = (char)('0' + value % 10); value /= 10; } while (value != 0);
    Add(text, digits + position);
}

static void AddHResult(TEXT *text, HRESULT hr) { Add(text, "hr="); AddHex(text, (ULONG)hr, 8); }

/* A wide string as ASCII, everything else as \uXXXX. */
static void AddWide(TEXT *text, const WCHAR *string, ULONG characters)
{
    ULONG index;
    for (index = 0; index < characters; index++) {
        WCHAR character = string[index];
        if (character >= 0x20 && character < 0x7F && character != '\\') {
            AddCharacter(text, (char)character);
        } else {
            Add(text, "\\u");
            AddHex(text, character, 4);
        }
    }
}

/*===========================================================================
  The two implementations.
===========================================================================*/
typedef struct _SIDE {
    const char *label;
    HMODULE     module;
} SIDE;

static SIDE g_xp = { "XP", NULL };     /* XPOLEAUT.DLL, when present */
static SIDE g_ex = { "EX", NULL };     /* the system's oleaut32 -> ExOleaut */

static FARPROC Routine(const SIDE *side, const char *name) { return GetProcAddress(side->module, name); }

typedef HRESULT (WINAPI *PFN_VARIANT_CLEAR)(VARIANT *);
typedef HRESULT (WINAPI *PFN_VARIANT_COPY)(VARIANT *, const VARIANT *);
typedef HRESULT (WINAPI *PFN_CHANGE_TYPE_EX)(VARIANT *, const VARIANT *, LCID, USHORT, VARTYPE);
typedef BSTR    (WINAPI *PFN_ALLOC_STRING)(const WCHAR *);
typedef SAFEARRAY *(WINAPI *PFN_SA_CREATE)(VARTYPE, UINT, SAFEARRAYBOUND *);
typedef SAFEARRAY *(WINAPI *PFN_SA_CREATE_EX)(VARTYPE, UINT, SAFEARRAYBOUND *, PVOID);
typedef SAFEARRAY *(WINAPI *PFN_SA_CREATE_VECTOR)(VARTYPE, LONG, ULONG);
typedef SAFEARRAY *(WINAPI *PFN_SA_CREATE_VECTOR_EX)(VARTYPE, LONG, ULONG, PVOID);
typedef HRESULT (WINAPI *PFN_SA_ARRAY)(SAFEARRAY *);
typedef HRESULT (WINAPI *PFN_SA_COPY)(SAFEARRAY *, SAFEARRAY **);
typedef HRESULT (WINAPI *PFN_SA_COPY_DATA)(SAFEARRAY *, SAFEARRAY *);
typedef HRESULT (WINAPI *PFN_SA_ELEMENT)(SAFEARRAY *, LONG *, void *);
typedef HRESULT (WINAPI *PFN_SA_REDIM)(SAFEARRAY *, SAFEARRAYBOUND *);
typedef HRESULT (WINAPI *PFN_SA_VARTYPE)(SAFEARRAY *, VARTYPE *);

static HRESULT SideVariantClear(const SIDE *side, VARIANT *variant)
{
    return ((PFN_VARIANT_CLEAR)Routine(side, "VariantClear"))(variant);
}

static BSTR SideAllocString(const SIDE *side, const WCHAR *text)
{
    return ((PFN_ALLOC_STRING)Routine(side, "SysAllocString"))(text);
}

/*---------------------------------------------------------------------------
  Recording a case: one result text per side, compared.
---------------------------------------------------------------------------*/
static void RecordCase(const char *section, const char *name, const TEXT *xpResult, const TEXT *exResult)
{
    static TEXT line;
    g_cases++;
    Reset(&line);
    if (g_xp.module == NULL) {
        Add(&line, "EX   ");
    } else if (xpResult->length == exResult->length && TextLength(xpResult->data) == TextLength(exResult->data) &&
               SameBytes(xpResult->data, exResult->data, (DWORD)exResult->length)) {
        Add(&line, "SAME ");
        g_same++;
    } else {
        Add(&line, "DIFF ");
        g_differences++;
    }
    Add(&line, section); AddCharacter(&line, ' '); Add(&line, name); AddCharacter(&line, ' ');
    if (g_xp.module != NULL && !(line.data[0] == 'S')) {
        Add(&line, "XP="); Add(&line, xpResult->data); Add(&line, " EX=");
    }
    Add(&line, exResult->data);
    Add(&line, "\r\n");
    WriteReport(line.data);
}

/* A check of the system's result against an expected text. XP's result is
   shown after xpLabel: " XP(defect)=" where XP's is one of the defects,
   " XP=" for a reference. */
static void RecordCheck(const char *name, const TEXT *exResult, const char *expected, const TEXT *xpResult,
                        const char *xpLabel)
{
    static TEXT line;
    BOOL passed = TextLength(exResult->data) == TextLength(expected) &&
                  SameBytes(exResult->data, expected, TextLength(expected));
    g_checks++;
    if (!passed) g_checkFailures++;
    Reset(&line);
    Add(&line, passed ? "CHECK PASS F " : "CHECK FAIL F ");
    Add(&line, name);
    Add(&line, " EX="); Add(&line, exResult->data);
    Add(&line, " expected="); Add(&line, expected);
    if (g_xp.module != NULL) { Add(&line, xpLabel); Add(&line, xpResult->data); }
    Add(&line, "\r\n");
    WriteReport(line.data);
}

/*===========================================================================
  A test object: an IDispatch whose value property (DISPID_VALUE, property
  get) returns a chosen VARIANT with a chosen HRESULT.
===========================================================================*/
typedef struct _TEST_OBJECT {
    const EX_DISPATCH_VTBL *vtbl;
    LONG    references;
    VARIANT value;
    HRESULT result;
    struct _TEST_OBJECT *inner;    /* returned (AddRef'ed) when value.vt is VT_DISPATCH */
} TEST_OBJECT;

static const EX_GUID IidUnknown  = { 0x00000000, 0x0000, 0x0000, { 0xC0, 0, 0, 0, 0, 0, 0, 0x46 } };
static const EX_GUID IidDispatch = { 0x00020400, 0x0000, 0x0000, { 0xC0, 0, 0, 0, 0, 0, 0, 0x46 } };

static BOOL SameGuid(const EX_GUID *a, const EX_GUID *b) { return SameBytes(a, b, sizeof(EX_GUID)); }

static HRESULT WINAPI ObjectQueryInterface(EX_DISPATCH *self, const EX_GUID *iid, void **object)
{
    if (SameGuid(iid, &IidUnknown) || SameGuid(iid, &IidDispatch)) {
        ((TEST_OBJECT *)self)->references++;
        *object = self;
        return S_OK;
    }
    *object = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI ObjectAddRef(EX_DISPATCH *self)  { return (ULONG)++((TEST_OBJECT *)self)->references; }
static ULONG WINAPI ObjectRelease(EX_DISPATCH *self) { return (ULONG)--((TEST_OBJECT *)self)->references; }
static HRESULT WINAPI ObjectGetTypeInfoCount(EX_DISPATCH *self, UINT *count) { (void)self; *count = 0; return S_OK; }
static HRESULT WINAPI ObjectGetTypeInfo(EX_DISPATCH *self, UINT index, LCID lcid, void **typeInfo)
{
    (void)self; (void)index; (void)lcid; *typeInfo = NULL; return E_NOTIMPL;
}
static HRESULT WINAPI ObjectGetIDsOfNames(EX_DISPATCH *self, const EX_GUID *iid, LPCOLESTR *names, UINT count,
                                          LCID lcid, DISPID *dispids)
{
    (void)self; (void)iid; (void)names; (void)count; (void)lcid; (void)dispids; return DISP_E_UNKNOWNNAME;
}
static HRESULT WINAPI ObjectInvoke(EX_DISPATCH *self, DISPID member, const EX_GUID *iid, LCID lcid, WORD flags,
                                   DISPPARAMS *parameters, VARIANT *result, void *exceptionInfo, UINT *argumentError)
{
    TEST_OBJECT *object = (TEST_OBJECT *)self;
    (void)iid; (void)lcid; (void)parameters; (void)exceptionInfo; (void)argumentError;
    if (member != DISPID_VALUE || (flags & DISPATCH_PROPERTYGET) == 0 || result == NULL) return DISP_E_MEMBERNOTFOUND;
    if (EX_FAILED(object->result)) return object->result;
    ExCopyBytes(result, &object->value, sizeof(VARIANT));
    if (object->value.vt == VT_BSTR) result->u.bstrVal = SideAllocString(&g_ex, object->value.u.bstrVal);
    if (object->value.vt == VT_DISPATCH && object->inner != NULL) {
        object->inner->references++;
        result->u.pdispVal = (EX_DISPATCH *)object->inner;
    }
    return object->result;
}

static const EX_DISPATCH_VTBL ObjectVtbl = {
    ObjectQueryInterface, ObjectAddRef, ObjectRelease, ObjectGetTypeInfoCount, ObjectGetTypeInfo,
    ObjectGetIDsOfNames, ObjectInvoke
};

/* Object behaviours used as sources. */
enum {
    OBJECT_I4_42, OBJECT_BSTR_123, OBJECT_I8_MINUS5, OBJECT_UI8_MAX, OBJECT_R8_2_5, OBJECT_DISPATCH,
    OBJECT_FAILS, OBJECT_S_FALSE_I4_7, OBJECT_BYREF_I8, OBJECT_COUNT
};
static TEST_OBJECT g_objects[OBJECT_COUNT], g_innerObject;
static LONGLONG g_objectReferencedValue = -77;
static const WCHAR g_text123[] = { '1','2','3', 0 };

static void SetUpObjects(void)
{
    int index;
    ExZeroBytes(g_objects, sizeof(g_objects));
    ExZeroBytes(&g_innerObject, sizeof(g_innerObject));
    g_innerObject.vtbl = &ObjectVtbl; g_innerObject.references = 1;
    g_innerObject.value.vt = VT_I4; g_innerObject.value.u.lVal = 9;
    for (index = 0; index < OBJECT_COUNT; index++) {
        g_objects[index].vtbl = &ObjectVtbl;
        g_objects[index].references = 1;
    }
    g_objects[OBJECT_I4_42].value.vt = VT_I4;          g_objects[OBJECT_I4_42].value.u.lVal = 42;
    g_objects[OBJECT_BSTR_123].value.vt = VT_BSTR;     g_objects[OBJECT_BSTR_123].value.u.bstrVal = (BSTR)g_text123;
    g_objects[OBJECT_I8_MINUS5].value.vt = VT_I8;      g_objects[OBJECT_I8_MINUS5].value.u.llVal = -5;
    g_objects[OBJECT_UI8_MAX].value.vt = VT_UI8;       g_objects[OBJECT_UI8_MAX].value.u.ullVal = 0xFFFFFFFFFFFFFFFFULL;
    g_objects[OBJECT_R8_2_5].value.vt = VT_R8;         g_objects[OBJECT_R8_2_5].value.u.dblVal = 2.5;
    g_objects[OBJECT_DISPATCH].value.vt = VT_DISPATCH; g_objects[OBJECT_DISPATCH].inner = &g_innerObject;
    g_objects[OBJECT_FAILS].result = E_FAIL;
    g_objects[OBJECT_S_FALSE_I4_7].value.vt = VT_I4;   g_objects[OBJECT_S_FALSE_I4_7].value.u.lVal = 7;
    g_objects[OBJECT_S_FALSE_I4_7].result = S_FALSE;
    g_objects[OBJECT_BYREF_I8].value.vt = VT_BYREF | VT_I8;
    g_objects[OBJECT_BYREF_I8].value.u.pllVal = &g_objectReferencedValue;
}

/* Reference counts of every test object, for the results (a leak or an
   extra release shows as a different count). */
static void AddObjectCounts(TEXT *text)
{
    int index;
    Add(text, " refs=");
    for (index = 0; index < OBJECT_COUNT; index++) AddDecimal(text, (ULONG)g_objects[index].references);
    AddDecimal(text, (ULONG)g_innerObject.references);
}

/*===========================================================================
  Formatting a VARIANT (only what is defined: XP leaves the reserved words
  and the unused payload bytes as they were).
===========================================================================*/
static void AddArray(const SIDE *side, TEXT *text, SAFEARRAY *array);

static void AddObjectName(TEXT *text, const void *object)
{
    int index;
    if (object == NULL) { Add(text, "null"); return; }
    if (object == &g_innerObject) { Add(text, "inner"); return; }
    for (index = 0; index < OBJECT_COUNT; index++)
        if (object == &g_objects[index]) { Add(text, "object"); AddDecimal(text, (ULONG)index); return; }
    Add(text, "foreign");
}

static void AddScalar(const SIDE *side, TEXT *text, VARTYPE type, const void *value)
{
    switch (type) {
    case VT_EMPTY: case VT_NULL: break;
    case VT_I1: case VT_UI1: AddHex(text, *(const BYTE *)value, 2); break;
    case VT_I2: case VT_BOOL: case VT_UI2: AddHex(text, *(const USHORT *)value, 4); break;
    case VT_I4: case VT_R4: case VT_ERROR: case VT_UI4: case VT_INT: case VT_UINT:
        AddHex(text, *(const ULONG *)value, 8); break;
    case VT_R8: case VT_CY: case VT_DATE: case VT_I8: case VT_UI8:
        AddHex(text, *(const ULONGLONG *)value, 16); break;
    case VT_BSTR: {
        BSTR string = *(const BSTR *)value;
        if (string == NULL) { Add(text, "nullbstr"); break; }
        AddCharacter(text, '"'); AddWide(text, string, ((const ULONG *)string)[-1] / 2); AddCharacter(text, '"');
        Add(text, "/"); AddDecimal(text, ((const ULONG *)string)[-1]);
        break;
    }
    case VT_DISPATCH: case VT_UNKNOWN: AddObjectName(text, *(void *const *)value); break;
    default: Add(text, "?"); break;
    }
    (void)side;
}

static void AddDecimalFields(TEXT *text, const DECIMAL *decimal)
{
    Add(text, "scale="); AddDecimal(text, decimal->scale);
    Add(text, " sign="); AddHex(text, decimal->sign, 2);
    Add(text, " "); AddHex(text, decimal->Hi32, 8); AddHex(text, decimal->Mid32, 8); AddHex(text, decimal->Lo32, 8);
}

static void AddVariant(const SIDE *side, TEXT *text, const VARIANT *variant)
{
    VARTYPE type = variant->vt, base = (VARTYPE)(variant->vt & VT_TYPEMASK);
    Add(text, "vt="); AddHex(text, type, 4); AddCharacter(text, ' ');
    if ((type & VT_ARRAY) != 0 && (type & VT_BYREF) == 0) { AddArray(side, text, variant->u.parray); return; }
    if ((type & VT_BYREF) != 0) {
        if (variant->u.byref == NULL) { Add(text, "ref=null"); return; }
        Add(text, "ref:");
        if ((type & VT_ARRAY) != 0) { AddArray(side, text, *variant->u.pparray); return; }
        if (base == VT_VARIANT) { AddVariant(side, text, variant->u.pvarVal); return; }
        if (base == VT_DECIMAL) { AddDecimalFields(text, variant->u.pdecVal); return; }
        AddScalar(side, text, base, variant->u.byref);
        return;
    }
    if (type == VT_DECIMAL) { AddDecimalFields(text, (const DECIMAL *)variant); return; }
    if (type == VT_RECORD) { Add(text, "record"); return; }
    AddScalar(side, text, type, &variant->u);
}

static void AddArray(const SIDE *side, TEXT *text, SAFEARRAY *array)
{
    VARTYPE elementType = 0;
    HRESULT hr;
    ULONG count = 1, index;
    USHORT dimension;

    if (array == NULL) { Add(text, "array=null"); return; }
    Add(text, "array dims="); AddDecimal(text, array->cDims);
    Add(text, " features="); AddHex(text, array->fFeatures, 4);
    Add(text, " cb="); AddDecimal(text, array->cbElements);
    Add(text, " locks="); AddDecimal(text, array->cLocks);
    hr = ((PFN_SA_VARTYPE)Routine(side, "SafeArrayGetVartype"))(array, &elementType);
    Add(text, " vartype="); if (EX_FAILED(hr)) AddHResult(text, hr); else AddHex(text, elementType, 4);
    for (dimension = 0; dimension < array->cDims; dimension++) {
        Add(text, " ["); AddDecimal(text, array->rgsabound[dimension].cElements);
        AddCharacter(text, '@'); AddHex(text, (ULONG)array->rgsabound[dimension].lLbound, 8); AddCharacter(text, ']');
        count *= array->rgsabound[dimension].cElements;
    }
    if (array->pvData == NULL) { Add(text, " nodata"); return; }
    if (count > 8) count = 8;
    Add(text, " {");
    for (index = 0; index < count; index++) {
        const BYTE *element = (const BYTE *)array->pvData + index * array->cbElements;
        if (index != 0) AddCharacter(text, ',');
        if ((array->fFeatures & FADF_VARIANT) != 0) AddVariant(side, text, (const VARIANT *)element);
        else if (array->cbElements == 8) AddHex(text, *(const ULONGLONG *)element, 16);
        else if (array->cbElements == 4) AddHex(text, *(const ULONG *)element, 8);
        else Add(text, "?");
    }
    AddCharacter(text, '}');
}

/* An array's shape without its elements: dimensions, features, element
   size and the element type it records (SafeArrayGetVartype). */
static void AddArrayShape(const SIDE *side, TEXT *text, SAFEARRAY *array)
{
    VARTYPE elementType = 0;
    HRESULT hr = ((PFN_SA_VARTYPE)Routine(side, "SafeArrayGetVartype"))(array, &elementType);
    Add(text, "dims="); AddDecimal(text, array->cDims);
    Add(text, " features="); AddHex(text, array->fFeatures, 4);
    Add(text, " cb="); AddDecimal(text, array->cbElements);
    Add(text, " vartype="); if (EX_FAILED(hr)) AddHResult(text, hr); else AddHex(text, elementType, 4);
}

/*===========================================================================
  Section A -- routing.
===========================================================================*/
static const struct { USHORT ordinal; const char *name; } XpOrdinals[] = {
    {327, "SetOaNoCache"}, {329, "VarCyMulI8"},
    {333, "VarI8FromUI1"}, {334, "VarI8FromI2"}, {335, "VarI8FromR4"}, {336, "VarI8FromR8"},
    {337, "VarI8FromCy"}, {338, "VarI8FromDate"}, {339, "VarI8FromStr"}, {340, "VarI8FromDisp"},
    {341, "VarI8FromBool"}, {342, "VarI8FromI1"}, {343, "VarI8FromUI2"}, {344, "VarI8FromUI4"},
    {345, "VarI8FromDec"}, {346, "VarI2FromI8"}, {347, "VarI2FromUI8"}, {348, "VarI4FromI8"},
    {349, "VarI4FromUI8"}, {360, "VarR4FromI8"}, {361, "VarR4FromUI8"}, {362, "VarR8FromI8"},
    {363, "VarR8FromUI8"}, {364, "VarDateFromI8"}, {365, "VarDateFromUI8"}, {366, "VarCyFromI8"},
    {367, "VarCyFromUI8"}, {368, "VarBstrFromI8"}, {369, "VarBstrFromUI8"}, {370, "VarBoolFromI8"},
    {371, "VarBoolFromUI8"}, {372, "VarUI1FromI8"}, {373, "VarUI1FromUI8"}, {374, "VarDecFromI8"},
    {375, "VarDecFromUI8"}, {376, "VarI1FromI8"}, {377, "VarI1FromUI8"}, {378, "VarUI2FromI8"},
    {379, "VarUI2FromUI8"}, {425, "VarUI4FromI8"}, {426, "VarUI4FromUI8"}, {427, "VarI8FromUI8"},
    {428, "VarUI8FromI8"}, {429, "VarUI8FromUI1"}, {430, "VarUI8FromI2"}, {431, "VarUI8FromR4"},
    {432, "VarUI8FromR8"}, {433, "VarUI8FromCy"}, {434, "VarUI8FromDate"}, {435, "VarUI8FromStr"},
    {436, "VarUI8FromDisp"}, {437, "VarUI8FromBool"}, {438, "VarUI8FromI1"}, {439, "VarUI8FromUI2"},
    {440, "VarUI8FromUI4"}, {441, "VarUI8FromDec"},
};

static const char *const RedirectedNames[] = {
    "VariantClear", "VariantCopy", "VariantCopyInd", "VariantChangeType", "VariantChangeTypeEx",
    "SafeArrayCreate", "SafeArrayCreateEx", "SafeArrayCreateVector", "SafeArrayCreateVectorEx",
    "SafeArrayDestroy", "SafeArrayDestroyData", "SafeArrayCopy", "SafeArrayCopyData",
    "SafeArrayPutElement", "SafeArrayGetElement", "SafeArrayRedim",
    "SysAllocString", "SysAllocStringLen", "SysAllocStringByteLen", "SysReAllocString",
    "SysReAllocStringLen", "SysFreeString", "DispCallFunc",
};

/* TRUE when `address` lies inside the image of `module`. */
static BOOL InsideModule(HMODULE module, const void *address)
{
    const BYTE *base = (const BYTE *)module;
    ULONG size;
    if (module == NULL || address == NULL) return FALSE;
    size = *(const ULONG *)(base + *(const ULONG *)(base + 0x3C) + 0x50);
    return (const BYTE *)address >= base && (const BYTE *)address < base + size;
}

static void RunRoutingChecks(void)
{
    static const WCHAR exoleautName[] = { 'E','x','O','l','e','a','u','t','.','d','l','l', 0 };
    HMODULE exoleaut;
    unsigned index;
    static TEXT xp, ex;

    /* XP's ordinals: in each DLL, the ordinal and the name are one routine. */
    for (index = 0; index < sizeof(XpOrdinals) / sizeof(XpOrdinals[0]); index++) {
        FARPROC byOrdinal, byName;
        Reset(&xp); Reset(&ex);
        if (g_xp.module != NULL) {
            byOrdinal = GetProcAddress(g_xp.module, (LPCSTR)(ULONG_PTR)XpOrdinals[index].ordinal);
            byName = GetProcAddress(g_xp.module, XpOrdinals[index].name);
            Add(&xp, byOrdinal != NULL && byOrdinal == byName ? "ordinal=name" : "MISMATCH");
        }
        byOrdinal = GetProcAddress(g_ex.module, (LPCSTR)(ULONG_PTR)XpOrdinals[index].ordinal);
        byName = GetProcAddress(g_ex.module, XpOrdinals[index].name);
        Add(&ex, byOrdinal != NULL && byOrdinal == byName ? "ordinal=name" : "MISMATCH");
        if (g_xp.module == NULL) ExCopyBytes(&xp, &ex, sizeof(TEXT));
        RecordCase("A", XpOrdinals[index].name, &xp, &ex);
    }

    /* The redirected exports lead to ExOleaut; the genuine routine is at
       the alias, inside oleaut32. (Checked on the system DLL only.) */
    for (index = 0; index < sizeof(RedirectedNames) / sizeof(RedirectedNames[0]); index++) {
        FARPROC redirected = GetProcAddress(g_ex.module, RedirectedNames[index]);
        FARPROC genuine = GetProcAddress(g_ex.module, (LPCSTR)(ULONG_PTR)(EX_OLEAUT_FIRST_ALIAS_ORDINAL + index));
        /* ExOleaut is mapped by the first forwarder followed, so its handle
           is looked up only now. */
        exoleaut = GetModuleHandleW(exoleautName);
        Reset(&ex);
        Add(&ex, InsideModule(exoleaut, (const void *)redirected) ? "ExOleaut" : "NOT-EXOLEAUT");
        Add(&ex, InsideModule(g_ex.module, (const void *)genuine) ? "+alias" : "+NO-ALIAS");
        ExCopyBytes(&xp, &ex, sizeof(TEXT));
        RecordCase("A", RedirectedNames[index], &xp, &ex);
    }
}

/*===========================================================================
  Section B -- the conversion entry points, called directly.
===========================================================================*/
typedef HRESULT (WINAPI *PFN_FROM_DOUBLE)(double, void *);
typedef HRESULT (WINAPI *PFN_FROM_FLOAT)(float, void *);
typedef HRESULT (WINAPI *PFN_FROM_64)(ULONGLONG, void *);
typedef HRESULT (WINAPI *PFN_FROM_32)(ULONG, void *);
typedef HRESULT (WINAPI *PFN_FROM_POINTER)(const void *, void *);
typedef HRESULT (WINAPI *PFN_FROM_STRING)(LPCOLESTR, LCID, ULONG, void *);
typedef HRESULT (WINAPI *PFN_64_TO_STRING)(ULONGLONG, LCID, ULONG, BSTR *);
typedef HRESULT (WINAPI *PFN_FROM_DISPATCH)(void *, LCID, void *);
typedef HRESULT (WINAPI *PFN_CY_MUL_I8)(ULONGLONG, ULONGLONG, ULONGLONG *);

typedef enum { ARG_DOUBLE, ARG_FLOAT, ARG_64, ARG_32, ARG_POINTER } ARGUMENT_KIND;

/* One direct call: the output buffer starts filled with 0xCC so a partial
   or unexpected write shows; the output's `size` bytes are shown on
   success, nothing on failure (XP and EX both leave it alone). */
static void CallDirect(const SIDE *side, const char *function, ARGUMENT_KIND kind, double real, ULONGLONG bits,
                       const void *pointer, ULONG size, TEXT *text)
{
    BYTE output[16];
    FARPROC routine = Routine(side, function);
    HRESULT hr;
    ExZeroBytes(output, sizeof(output));
    {
        ULONG index;
        for (index = 0; index < sizeof(output); index++) output[index] = 0xCC;
    }
    if (routine == NULL) { Add(text, "missing"); return; }
    switch (kind) {
    case ARG_DOUBLE:  hr = ((PFN_FROM_DOUBLE)routine)(real, output); break;
    case ARG_FLOAT:   hr = ((PFN_FROM_FLOAT)routine)((float)real, output); break;
    case ARG_64:      hr = ((PFN_FROM_64)routine)(bits, output); break;
    case ARG_32:      hr = ((PFN_FROM_32)routine)((ULONG)bits, output); break;
    default:          hr = ((PFN_FROM_POINTER)routine)(pointer, output); break;
    }
    AddHResult(text, hr);
    if (EX_SUCCEEDED(hr)) {
        ULONG index;
        AddCharacter(text, ' ');
        if (size == 16) {
            AddDecimalFields(text, (const DECIMAL *)output);
        } else {
            for (index = size; index != 0; index--) AddHex(text, output[index - 1], 2);
        }
    }
}

static void Direct(const char *function, ARGUMENT_KIND kind, double real, ULONGLONG bits, const void *pointer,
                   ULONG size, const char *inputLabel)
{
    static TEXT xp, ex, name;
    Reset(&xp); Reset(&ex); Reset(&name);
    Add(&name, function); AddCharacter(&name, '('); Add(&name, inputLabel); AddCharacter(&name, ')');
    if (g_xp.module != NULL) CallDirect(&g_xp, function, kind, real, bits, pointer, size, &xp);
    CallDirect(&g_ex, function, kind, real, bits, pointer, size, &ex);
    RecordCase("B", name.data, &xp, &ex);
}

/* Inputs, each with the label it is reported under. */
typedef struct _REAL_INPUT { double value; const char *label; } REAL_INPUT;
typedef struct _BITS_INPUT { ULONGLONG value; const char *label; } BITS_INPUT;

static double MakeNaN(void)      { ULONGLONG bits = 0x7FF8000000000000ULL; double value; ExCopyBytes(&value, &bits, 8); return value; }
static double MakeInfinity(void) { ULONGLONG bits = 0x7FF0000000000000ULL; double value; ExCopyBytes(&value, &bits, 8); return value; }

/* Doubles for VarI8/UI8From R8/R4/Date: rounding (half to even), the
   +-2^62 limits of the signed conversions, the -0.5 .. 2^64 range of the
   unsigned ones (below 2^63: the inputs of 2^63..2^64 are XP's defect 2,
   section F), NaN and infinities. */
static const REAL_INPUT RealInputs[] = {
    {0.0, "0"}, {-0.0, "-0"}, {0.4999999999999999, "0.4999999999999999"}, {0.5, "0.5"}, {1.5, "1.5"},
    {2.5, "2.5"}, {3.5, "3.5"}, {-0.4, "-0.4"}, {-0.5, "-0.5"}, {-0.6, "-0.6"}, {-1.5, "-1.5"}, {-2.5, "-2.5"},
    {123456789.987, "123456789.987"}, {-123456789.5, "-123456789.5"}, {4503599627370495.5, "2^52-0.5"},
    {4503599627370497.0, "2^52+1"}, {4611686018427387392.0, "2^62-512"}, {4611686018427387904.0, "2^62"},
    {-4611686018427387904.0, "-2^62"}, {-4611686018427388928.0, "-2^62-1024"}, {9.2e18, "9.2e18"},
    {18446744073709551616.0, "2^64"}, {1e300, "1e300"}, {-1e300, "-1e300"}, {1e-300, "1e-300"},
    {16777217.0, "16777217"}, {1e10, "1e10"},
};

/* 64-bit values for the From-I8/UI8 functions (as bit patterns). */
static const BITS_INPUT BitsInputs[] = {
    {0, "0"}, {1, "1"}, {0xFFFFFFFFFFFFFFFFULL, "-1/max"}, {0x7F, "127"}, {0x80, "128"}, {0xFFFFFFFFFFFFFF80ULL, "-128"},
    {0xFFFFFFFFFFFFFF7FULL, "-129"}, {0xFF, "255"}, {0x100, "256"}, {0x7FFF, "32767"}, {0x8000, "32768"},
    {0xFFFFFFFFFFFF8000ULL, "-32768"}, {0xFFFFFFFFFFFF7FFFULL, "-32769"}, {0xFFFF, "65535"}, {0x10000, "65536"},
    {0x7FFFFFFF, "2^31-1"}, {0x80000000, "2^31"}, {0xFFFFFFFF80000000ULL, "-2^31"}, {0xFFFFFFFF7FFFFFFFULL, "-2^31-1"},
    {0xFFFFFFFF, "2^32-1"}, {0x100000000ULL, "2^32"}, {0xFFFFFFFF00000001ULL, "-(2^32-1)"},
    {922337203685476ULL, "cy-max-1"}, {922337203685477ULL, "cy-max"}, {(ULONGLONG)-922337203685476LL, "cy-min+1"},
    {(ULONGLONG)-922337203685477LL, "cy-min"}, {2958465, "date-max"}, {2958466, "date-max+1"},
    {(ULONGLONG)-657434LL, "date-min"}, {(ULONGLONG)-657435LL, "date-min-1"}, {0x1000001, "2^24+1"},
    {0x20000000000001ULL, "2^53+1"}, {0x7FFFFFFFFFFFFC00ULL, "2^63-1024"}, {0x7FFFFFFFFFFFFFFFULL, "2^63-1"},
    {0x8000000000000000ULL, "2^63"}, {0x8000000000000400ULL, "2^63+1024"}, {0xFFFFFFFFFFFFF800ULL, "2^64-2048"},
};

/* CY values (scaled by 10 000): the half-way cases of the rounding, and
   both sides of 2^32 / 10 000 (XP's defect 4 for VarI8FromCy: every
   negative amount and every amount from 429 496.7296 up, section F). */
static const BITS_INPUT CyInputs[] = {
    {0, "0"}, {1, "0.0001"}, {4999, "0.4999"}, {5000, "0.5"}, {5001, "0.5001"}, {10000, "1"}, {15000, "1.5"},
    {25000, "2.5"}, {35000, "3.5"}, {25001, "2.5001"}, {0xFFFFEC78ULL, "429496.2296"}, {0xFFFFFFFFULL, "429496.7295"},
    {(ULONGLONG)-5000LL, "-0.5"}, {(ULONGLONG)-15000LL, "-1.5"},
    {(ULONGLONG)-25000LL, "-2.5"}, {(ULONGLONG)-35000LL, "-3.5"}, {(ULONGLONG)-25001LL, "-2.5001"},
    {(ULONGLONG)-6000LL, "-0.6"}, {(ULONGLONG)-10000LL, "-1"}, {0x100000000ULL, "429496.7296"},
    {123456789012345ULL, "12345678901.2345"}, {0x7FFFFFFFFFFFFFFFULL, "cy-max"}, {0x8000000000000000ULL, "cy-min"},
};

/* XP's defect 4: VarI8FromCy rounds wrongly from every amount whose upper
   32 bits are not zero -- the negative ones and those of 429 496.7296 or
   more. */
static BOOL IsCyDefectInput(ULONGLONG amount) { return (amount >> 32) != 0; }

/* XP's defect 5: a negative 64-bit integer formatted with the number
   conventions of en-US without user overrides. */
static BOOL IsNlsDefectInput(LONGLONG value, LCID lcid, BOOL useNls, BOOL noUserOverride)
{
    return value < 0 && lcid == LCID_ENGLISH_US && useNls && noUserOverride;
}

/* 32-bit inputs for the small-type To-I8/UI8 functions. */
static const BITS_INPUT SmallInputs[] = {
    {0, "0"}, {1, "1"}, {0x7F, "0x7F"}, {0x80, "0x80"}, {0xFF, "0xFF"}, {0x7FFF, "0x7FFF"}, {0x8000, "0x8000"},
    {0xFFFF, "0xFFFF"}, {0x7FFFFFFF, "0x7FFFFFFF"}, {0x80000000, "0x80000000"}, {0xFFFFFFFF, "0xFFFFFFFF"},
};

/* DECIMALs: integers and scaled values, signs, the 64-bit limits, invalid
   scale and sign bytes. (Negative scale-0 values with a zero half are
   XP's defect 3, section F.) */
typedef struct _DECIMAL_INPUT { BYTE scale, sign; ULONG hi, mid, lo; const char *label; } DECIMAL_INPUT;
static const DECIMAL_INPUT DecimalInputs[] = {
    {0, 0, 0, 0, 0, "0"}, {0, 0, 0, 0, 12345, "12345"}, {0, 0x80, 0, 1, 1, "-(2^32+1)"},
    {0, 0, 0, 0x7FFFFFFF, 0xFFFFFFFF, "2^63-1"}, {0, 0, 0, 0x80000000, 0, "2^63"},
    {0, 0x80, 0, 0x80000000, 1, "-(2^63+1)"}, {0, 0, 0, 0xFFFFFFFF, 0xFFFFFFFF, "2^64-1"}, {0, 0, 1, 0, 0, "2^64"},
    {0, 0x80, 0, 0, 0, "-0"}, {2, 0, 0, 0, 12345, "123.45"}, {1, 0, 0, 0, 25, "2.5"}, {1, 0, 0, 0, 35, "3.5"},
    {1, 0x80, 0, 0, 25, "-2.5"}, {1, 0x80, 0, 0, 5, "-0.5"}, {1, 0x80, 0, 0, 6, "-0.6"},
    {28, 0, 0x204FCE5E, 0x3E250261, 0x10000000, "1.0(scale28)"}, {10, 0, 0, 0x02540BE4, 0x00000000, "1(scale10)?"},
    {19, 0, 0x0000000A, 0, 0, "large-scale19"}, {29, 0, 0, 0, 1, "scale29"}, {0, 0x01, 0, 0, 1, "sign01"},
    {0, 0x81, 0, 0, 1, "sign81"},
};

/* Text for VarI8FromStr / VarUI8FromStr (parsed by the locale). */
static const WCHAR *const StringInputs[] = {
    L"0", L"42", L"-42", L"  17  ", L"+7", L"1.5", L"2.5", L"3.5", L"-2.5", L"0.5", L"0.05", L"0.51",
    L"2.50000000000000000001", L"9223372036854775807", L"9223372036854775808", L"-9223372036854775808",
    L"-9223372036854775809", L"9223372036854775807.5", L"18446744073709551615", L"18446744073709551616",
    L"10000000000000000000", L"9999999999999999999", L"9999999999999999999.5", L"19999999999999999999",
    L"4294967295.5", L"4294967296.5", L"4194967296.5", L"5294967296.5", L"999999999.5", L"1e18", L"1e19",
    L"1e20", L"1.5e1", L"&H7FFFFFFFFFFFFFFF", L"&HFFFFFFFFFFFFFFFF", L"&H10000000000000000", L"&H8000000000000000",
    L"&O777777777777777777777", L"&O1777777777777777777777", L"&O2000000000000000000000", L"12,345",
    L"1.234,5", L"1,5", L"abc", L"", L"-0", L"(5)", L"5-", L"1 000", L"0.0000000000000000000000001",
    L"123456789012345678901234567890",
};

static void RunDirectConversions(void)
{
    /* `single`: the routine takes a float (4 bytes on the stack), not a
       double -- the caller must push exactly what the stdcall callee pops. */
    static const struct { const char *name; BOOL single; } FromReal[] = {
        {"VarI8FromR8", FALSE}, {"VarI8FromR4", TRUE}, {"VarI8FromDate", FALSE},
        {"VarUI8FromR8", FALSE}, {"VarUI8FromR4", TRUE}, {"VarUI8FromDate", FALSE} };
    static const struct { const char *name; ULONG size; } From64[] = {
        {"VarI2FromI8", 2}, {"VarI2FromUI8", 2}, {"VarI4FromI8", 4}, {"VarI4FromUI8", 4},
        {"VarR4FromI8", 4}, {"VarR4FromUI8", 4}, {"VarR8FromI8", 8}, {"VarR8FromUI8", 8},
        {"VarDateFromI8", 8}, {"VarDateFromUI8", 8}, {"VarCyFromI8", 8}, {"VarCyFromUI8", 8},
        {"VarBoolFromI8", 2}, {"VarBoolFromUI8", 2}, {"VarUI1FromI8", 1}, {"VarUI1FromUI8", 1},
        {"VarDecFromI8", 16}, {"VarDecFromUI8", 16}, {"VarI1FromI8", 1}, {"VarI1FromUI8", 1},
        {"VarUI2FromI8", 2}, {"VarUI2FromUI8", 2}, {"VarUI4FromI8", 4}, {"VarUI4FromUI8", 4},
        {"VarI8FromUI8", 8}, {"VarUI8FromI8", 8} };
    static const char *const FromSmall[] = {
        "VarI8FromUI1", "VarI8FromI2", "VarI8FromBool", "VarI8FromI1", "VarI8FromUI2", "VarI8FromUI4",
        "VarUI8FromUI1", "VarUI8FromI2", "VarUI8FromBool", "VarUI8FromI1", "VarUI8FromUI2", "VarUI8FromUI4" };
    static const LCID Locales[] = { LCID_ENGLISH_US, LCID_GERMAN, LCID_FRENCH };
    unsigned function, input, locale;
    static TEXT label;

    for (function = 0; function < sizeof(FromReal) / sizeof(FromReal[0]); function++) {
        ARGUMENT_KIND kind = FromReal[function].single ? ARG_FLOAT : ARG_DOUBLE;
        for (input = 0; input < sizeof(RealInputs) / sizeof(RealInputs[0]); input++)
            Direct(FromReal[function].name, kind, RealInputs[input].value, 0, NULL, 8, RealInputs[input].label);
        Direct(FromReal[function].name, kind, MakeNaN(), 0, NULL, 8, "NaN");
        Direct(FromReal[function].name, kind, MakeInfinity(), 0, NULL, 8, "+inf");
        Direct(FromReal[function].name, kind, -MakeInfinity(), 0, NULL, 8, "-inf");
    }
    for (function = 0; function < sizeof(From64) / sizeof(From64[0]); function++)
        for (input = 0; input < sizeof(BitsInputs) / sizeof(BitsInputs[0]); input++)
            Direct(From64[function].name, ARG_64, 0, BitsInputs[input].value, NULL, From64[function].size,
                   BitsInputs[input].label);
    for (input = 0; input < sizeof(CyInputs) / sizeof(CyInputs[0]); input++) {
        if (!IsCyDefectInput(CyInputs[input].value))
            Direct("VarI8FromCy", ARG_64, 0, CyInputs[input].value, NULL, 8, CyInputs[input].label);
        Direct("VarUI8FromCy", ARG_64, 0, CyInputs[input].value, NULL, 8, CyInputs[input].label);
    }
    for (function = 0; function < sizeof(FromSmall) / sizeof(FromSmall[0]); function++)
        for (input = 0; input < sizeof(SmallInputs) / sizeof(SmallInputs[0]); input++)
            Direct(FromSmall[function], ARG_32, 0, SmallInputs[input].value, NULL, 8, SmallInputs[input].label);
    for (input = 0; input < sizeof(DecimalInputs) / sizeof(DecimalInputs[0]); input++) {
        DECIMAL decimal;
        ExZeroBytes(&decimal, sizeof(decimal));
        decimal.scale = DecimalInputs[input].scale; decimal.sign = DecimalInputs[input].sign;
        decimal.Hi32 = DecimalInputs[input].hi; decimal.Mid32 = DecimalInputs[input].mid; decimal.Lo32 = DecimalInputs[input].lo;
        Direct("VarI8FromDec", ARG_POINTER, 0, 0, &decimal, 8, DecimalInputs[input].label);
        Direct("VarUI8FromDec", ARG_POINTER, 0, 0, &decimal, 8, DecimalInputs[input].label);
    }

    /* Strings: three locales, without and with user overrides. */
    for (input = 0; input < sizeof(StringInputs) / sizeof(StringInputs[0]); input++)
        for (locale = 0; locale < sizeof(Locales) / sizeof(Locales[0]); locale++) {
            static const ULONG Flags[] = { 0, LOCALE_NOUSEROVERRIDE };
            unsigned flag;
            for (flag = 0; flag < 2; flag++) {
                static const char *const Functions[] = { "VarI8FromStr", "VarUI8FromStr" };
                unsigned which;
                for (which = 0; which < 2; which++) {
                    static TEXT xp, ex;
                    LONGLONG output;
                    HRESULT hr;
                    Reset(&xp); Reset(&ex); Reset(&label);
                    Add(&label, Functions[which]); Add(&label, "(\"");
                    AddWide(&label, (const WCHAR *)StringInputs[input], WideLength((const WCHAR *)StringInputs[input]));
                    Add(&label, "\",lcid="); AddHex(&label, Locales[locale], 4);
                    Add(&label, ",flags="); AddHex(&label, Flags[flag], 8); AddCharacter(&label, ')');
                    if (g_xp.module != NULL) {
                        output = 0x1111111111111111LL;
                        hr = ((PFN_FROM_STRING)Routine(&g_xp, Functions[which]))((LPCOLESTR)StringInputs[input],
                                                                                 Locales[locale], Flags[flag], &output);
                        AddHResult(&xp, hr);
                        if (EX_SUCCEEDED(hr)) { AddCharacter(&xp, ' '); AddHex(&xp, (ULONGLONG)output, 16); }
                    }
                    output = 0x1111111111111111LL;
                    hr = ((PFN_FROM_STRING)Routine(&g_ex, Functions[which]))((LPCOLESTR)StringInputs[input],
                                                                             Locales[locale], Flags[flag], &output);
                    AddHResult(&ex, hr);
                    if (EX_SUCCEEDED(hr)) { AddCharacter(&ex, ' '); AddHex(&ex, (ULONGLONG)output, 16); }
                    RecordCase("B", label.data, &xp, &ex);
                }
            }
        }

    /* VarBstrFromI8 / VarBstrFromUI8: digits, and LOCALE_USE_NLS in five
       locales without user overrides and two with them (values below
       -(2^32-1) without LOCALE_USE_NLS are XP's defect 1, negative values
       with en-US's conventions without user overrides XP's defect 5:
       section F). */
    {
        static const struct { LCID lcid; ULONG flags; } Combinations[] = {
            {LCID_ENGLISH_US, 0},
            {LCID_ENGLISH_US, LOCALE_USE_NLS}, {LCID_GERMAN, LOCALE_USE_NLS},
            {LCID_ENGLISH_US, LOCALE_USE_NLS | LOCALE_NOUSEROVERRIDE}, {LCID_GERMAN, LOCALE_USE_NLS | LOCALE_NOUSEROVERRIDE},
            {LCID_FRENCH, LOCALE_USE_NLS | LOCALE_NOUSEROVERRIDE}, {LCID_JAPANESE, LOCALE_USE_NLS | LOCALE_NOUSEROVERRIDE},
            {LCID_RUSSIAN, LOCALE_USE_NLS | LOCALE_NOUSEROVERRIDE},
        };
        static const char *const Functions[] = { "VarBstrFromI8", "VarBstrFromUI8" };
        unsigned which;
        for (which = 0; which < 2; which++)
            for (input = 0; input < sizeof(BitsInputs) / sizeof(BitsInputs[0]); input++) {
                ULONGLONG value = BitsInputs[input].value;
                unsigned combination;
                for (combination = 0; combination < sizeof(Combinations) / sizeof(Combinations[0]); combination++) {
                    LCID lcid = Combinations[combination].lcid;
                    ULONG flags = Combinations[combination].flags;
                    BOOL useNls = (flags & LOCALE_USE_NLS) != 0;
                    static TEXT xp, ex;
                    BSTR result;
                    HRESULT hr;
                    if (which == 0 && !useNls && (LONGLONG)value < -4294967295LL) continue;          /* defect 1 */
                    if (which == 0 && IsNlsDefectInput((LONGLONG)value, lcid, useNls,
                                                       (flags & LOCALE_NOUSEROVERRIDE) != 0)) continue; /* defect 5 */
                    Reset(&xp); Reset(&ex); Reset(&label);
                    Add(&label, Functions[which]); AddCharacter(&label, '('); Add(&label, BitsInputs[input].label);
                    Add(&label, ",lcid="); AddHex(&label, lcid, 4); Add(&label, ",flags="); AddHex(&label, flags, 8);
                    AddCharacter(&label, ')');
                    if (g_xp.module != NULL) {
                        result = NULL;
                        hr = ((PFN_64_TO_STRING)Routine(&g_xp, Functions[which]))(value, lcid, flags, &result);
                        AddHResult(&xp, hr);
                        if (EX_SUCCEEDED(hr)) { AddCharacter(&xp, ' '); AddScalar(&g_xp, &xp, VT_BSTR, &result); }
                        if (EX_SUCCEEDED(hr) && result != NULL) {
                            VARIANT holder; ExZeroBytes(&holder, sizeof(holder));
                            holder.vt = VT_BSTR; holder.u.bstrVal = result; SideVariantClear(&g_xp, &holder);
                        }
                    }
                    result = NULL;
                    hr = ((PFN_64_TO_STRING)Routine(&g_ex, Functions[which]))(value, lcid, flags, &result);
                    AddHResult(&ex, hr);
                    if (EX_SUCCEEDED(hr)) { AddCharacter(&ex, ' '); AddScalar(&g_ex, &ex, VT_BSTR, &result); }
                    if (EX_SUCCEEDED(hr) && result != NULL) {
                        VARIANT holder; ExZeroBytes(&holder, sizeof(holder));
                        holder.vt = VT_BSTR; holder.u.bstrVal = result; SideVariantClear(&g_ex, &holder);
                    }
                    RecordCase("B", label.data, &xp, &ex);
                }
            }
    }

    /* VarCyMulI8: signs, the 2^63 boundary of the product. */
    {
        static const struct { ULONGLONG cy, factor; const char *label; } Products[] = {
            {10000, 3, "1*3"}, {(ULONGLONG)-10000LL, 3, "-1*3"}, {10000, (ULONGLONG)-3LL, "1*-3"},
            {(ULONGLONG)-10000LL, (ULONGLONG)-3LL, "-1*-3"}, {0x7FFFFFFFFFFFFFFFULL, 1, "max*1"},
            {0x7FFFFFFFFFFFFFFFULL, 2, "max*2"}, {0x8000000000000000ULL, 1, "min*1"},
            {0x4000000000000000ULL, 2, "2^62*2"}, {0x4000000000000000ULL, (ULONGLONG)-2LL, "2^62*-2"},
            {0x100000000ULL, 0x100000000ULL, "2^32*2^32"}, {0xFFFFFFFFULL, 0xFFFFFFFFULL, "(2^32-1)^2"},
            {0, 0x8000000000000000ULL, "0*min"},
        };
        unsigned index;
        for (index = 0; index < sizeof(Products) / sizeof(Products[0]); index++) {
            static TEXT xp, ex;
            ULONGLONG output;
            HRESULT hr;
            Reset(&xp); Reset(&ex); Reset(&label);
            Add(&label, "VarCyMulI8("); Add(&label, Products[index].label); AddCharacter(&label, ')');
            if (g_xp.module != NULL) {
                output = 0x1111111111111111ULL;
                hr = ((PFN_CY_MUL_I8)Routine(&g_xp, "VarCyMulI8"))(Products[index].cy, Products[index].factor, &output);
                AddHResult(&xp, hr); AddCharacter(&xp, ' '); AddHex(&xp, output, 16);
            }
            output = 0x1111111111111111ULL;
            hr = ((PFN_CY_MUL_I8)Routine(&g_ex, "VarCyMulI8"))(Products[index].cy, Products[index].factor, &output);
            AddHResult(&ex, hr); AddCharacter(&ex, ' '); AddHex(&ex, output, 16);
            RecordCase("B", label.data, &xp, &ex);
        }
    }

    /* VarI8FromDisp / VarUI8FromDisp: every object behaviour. */
    {
        static const char *const Functions[] = { "VarI8FromDisp", "VarUI8FromDisp" };
        unsigned which, object;
        for (which = 0; which < 2; which++)
            for (object = 0; object <= OBJECT_COUNT; object++) {
                static TEXT xp, ex;
                ULONGLONG output;
                HRESULT hr;
                void *target = object == OBJECT_COUNT ? NULL : (void *)&g_objects[object];
                Reset(&xp); Reset(&ex); Reset(&label);
                Add(&label, Functions[which]); Add(&label, "(object"); AddDecimal(&label, object); AddCharacter(&label, ')');
                if (g_xp.module != NULL) {
                    output = 0x1111111111111111ULL;
                    hr = ((PFN_FROM_DISPATCH)Routine(&g_xp, Functions[which]))(target, LCID_ENGLISH_US, &output);
                    AddHResult(&xp, hr);
                    if (EX_SUCCEEDED(hr)) { AddCharacter(&xp, ' '); AddHex(&xp, output, 16); }
                    AddObjectCounts(&xp);
                }
                output = 0x1111111111111111ULL;
                hr = ((PFN_FROM_DISPATCH)Routine(&g_ex, Functions[which]))(target, LCID_ENGLISH_US, &output);
                AddHResult(&ex, hr);
                if (EX_SUCCEEDED(hr)) { AddCharacter(&ex, ' '); AddHex(&ex, output, 16); }
                AddObjectCounts(&ex);
                RecordCase("B", label.data, &xp, &ex);
            }
    }
}

/*===========================================================================
  Section C -- VariantChangeTypeEx.
===========================================================================*/

/* A source value: its type, its payload, and how it is passed. */
typedef enum { PASS_VALUE, PASS_REFERENCE, PASS_REFERENCE_TO_VARIANT } PASSING;

typedef struct _SOURCE {
    const char *label;
    VARTYPE     type;
    ULONGLONG   bits;          /* scalar payload */
    double      real;          /* VT_R8 / VT_R4 / VT_DATE */
    const WCHAR *text;         /* VT_BSTR */
    const DECIMAL_INPUT *decimal;
    int         object;        /* VT_DISPATCH: g_objects index, -1 for NULL */
} SOURCE;

/* Storage for one side's source VARIANT and what it refers to. */
typedef struct _SOURCE_STORAGE {
    VARIANT   variant;         /* what is passed */
    VARIANT   referencedVariant;
    BYTE      referencedValue[16];
} SOURCE_STORAGE;

static void BuildSource(const SIDE *side, const SOURCE *source, PASSING passing, SOURCE_STORAGE *storage)
{
    VARIANT value;
    ExZeroBytes(storage, sizeof(*storage));
    ExZeroBytes(&value, sizeof(value));
    value.vt = source->type;
    switch (source->type) {
    case VT_R8: case VT_DATE: value.u.dblVal = source->real; break;
    case VT_R4: value.u.fltVal = (float)source->real; break;
    case VT_BSTR: value.u.bstrVal = SideAllocString(side, source->text); break;
    case VT_DECIMAL: {
        DECIMAL *decimal = (DECIMAL *)&value;
        decimal->scale = source->decimal->scale; decimal->sign = source->decimal->sign;
        decimal->Hi32 = source->decimal->hi; decimal->Mid32 = source->decimal->mid; decimal->Lo32 = source->decimal->lo;
        value.vt = VT_DECIMAL;
        break;
    }
    case VT_DISPATCH:
        value.u.pdispVal = source->object < 0 ? NULL : (EX_DISPATCH *)&g_objects[source->object];
        if (source->object >= 0) g_objects[source->object].references++;
        break;
    default: value.u.ullVal = source->bits; break;
    }
    if (passing == PASS_VALUE) {
        storage->variant = value;
    } else if (passing == PASS_REFERENCE_TO_VARIANT) {
        storage->referencedVariant = value;
        storage->variant.vt = VT_BYREF | VT_VARIANT;
        storage->variant.u.pvarVal = &storage->referencedVariant;
    } else {
        if (source->type == VT_DECIMAL) ExCopyBytes(storage->referencedValue, &value, sizeof(DECIMAL));
        else ExCopyBytes(storage->referencedValue, &value.u, 8);
        storage->variant.vt = (VARTYPE)(VT_BYREF | source->type);
        storage->variant.u.byref = storage->referencedValue;
    }
}

static void ReleaseSource(const SIDE *side, PASSING passing, SOURCE_STORAGE *storage)
{
    if (passing == PASS_VALUE) SideVariantClear(side, &storage->variant);
    else if (passing == PASS_REFERENCE_TO_VARIANT) SideVariantClear(side, &storage->referencedVariant);
    else {
        /* the referenced value: a BSTR or an object reference to release */
        VARIANT holder;
        ExZeroBytes(&holder, sizeof(holder));
        holder.vt = (VARTYPE)(storage->variant.vt & ~VT_BYREF);
        if (holder.vt == VT_BSTR || holder.vt == VT_DISPATCH) {
            ExCopyBytes(&holder.u, storage->referencedValue, 4);
            SideVariantClear(side, &holder);
        }
    }
}

static void ConvertOnce(const SIDE *side, const SOURCE *source, PASSING passing, VARTYPE target, LCID lcid,
                        USHORT flags, TEXT *text)
{
    SOURCE_STORAGE storage;
    VARIANT result;
    HRESULT hr;
    BuildSource(side, source, passing, &storage);
    ExZeroBytes(&result, sizeof(result));
    hr = ((PFN_CHANGE_TYPE_EX)Routine(side, "VariantChangeTypeEx"))(&result, &storage.variant, lcid, flags, target);
    AddHResult(text, hr);
    if (EX_SUCCEEDED(hr)) { AddCharacter(text, ' '); AddVariant(side, text, &result); }
    SideVariantClear(side, &result);
    ReleaseSource(side, passing, &storage);
    AddObjectCounts(text);
}

static void Convert(const SOURCE *source, PASSING passing, VARTYPE target, LCID lcid, USHORT flags)
{
    static const char *const PassingNames[] = { "", "byref:", "byrefvariant:" };
    static TEXT xp, ex, name;
    Reset(&xp); Reset(&ex); Reset(&name);
    Add(&name, PassingNames[passing]); Add(&name, source->label); Add(&name, "->"); AddHex(&name, target, 4);
    if (lcid != LCID_ENGLISH_US) { Add(&name, ",lcid="); AddHex(&name, lcid, 4); }
    if (flags != 0) { Add(&name, ",flags="); AddHex(&name, flags, 4); }
    if (g_xp.module != NULL) ConvertOnce(&g_xp, source, passing, target, lcid, flags, &xp);
    ConvertOnce(&g_ex, source, passing, target, lcid, flags, &ex);
    RecordCase("C", name.data, &xp, &ex);
}

static const VARTYPE Targets[] = {
    VT_EMPTY, VT_NULL, VT_I2, VT_I4, VT_R4, VT_R8, VT_CY, VT_DATE, VT_BSTR, VT_DISPATCH, VT_ERROR, VT_BOOL,
    VT_VARIANT, VT_UNKNOWN, VT_DECIMAL, 15, VT_I1, VT_UI1, VT_UI2, VT_UI4, VT_I8, VT_UI8, VT_INT, VT_UINT,
    VT_RECORD, VT_ARRAY | VT_UI1, VT_ARRAY | VT_I8, VT_BYREF | VT_I8, VT_BYREF | VT_UI8, VT_VECTOR | VT_I8,
};

/* TRUE for a source -> target pair whose XP result is one of the defects
   ExOleaut corrects (section F checks those instead). */
static BOOL IsXpDefectPair(const SOURCE *source, VARTYPE target, LCID lcid, USHORT flags)
{
    if (source->type == VT_I8 && target == VT_BSTR && (flags & VARIANT_USE_NLS) == 0 &&
        (LONGLONG)source->bits < -4294967295LL)
        return TRUE;
    if (source->type == VT_I8 && target == VT_BSTR &&
        IsNlsDefectInput((LONGLONG)source->bits, lcid, (flags & VARIANT_USE_NLS) != 0,
                         (flags & VARIANT_NOUSEROVERRIDE) != 0))
        return TRUE;
    if (source->type == VT_CY && target == VT_I8 && IsCyDefectInput(source->bits))
        return TRUE;
    if (target == VT_UI8 && (source->type == VT_R8 || source->type == VT_DATE || source->type == VT_R4) &&
        source->real >= 9223372036854775808.0 && source->real < 18446744073709551616.0)
        return TRUE;
    if (target == VT_UI8 && source->type == VT_DECIMAL && source->decimal->scale == 0 && source->decimal->sign != 0 &&
        source->decimal->hi == 0 && (source->decimal->mid | source->decimal->lo) != 0 &&
        (source->decimal->mid == 0 || source->decimal->lo == 0))
        return TRUE;
    return FALSE;
}

static void ConvertToEveryTarget(const SOURCE *source, PASSING passing)
{
    unsigned index;
    for (index = 0; index < sizeof(Targets) / sizeof(Targets[0]); index++)
        if (!IsXpDefectPair(source, Targets[index], LCID_ENGLISH_US, 0))
            Convert(source, passing, Targets[index], LCID_ENGLISH_US, 0);
}

static void RunChangeTypeMatrix(void)
{
    static SOURCE Sources[256];
    unsigned count = 0, index;
    static const DECIMAL_INPUT *decimalInput;

    /* VT_I8 and VT_UI8 values to every target. */
    for (index = 0; index < sizeof(BitsInputs) / sizeof(BitsInputs[0]); index++) {
        SOURCE source;
        ExZeroBytes(&source, sizeof(source));
        source.label = BitsInputs[index].label; source.bits = BitsInputs[index].value;
        source.type = VT_I8; ConvertToEveryTarget(&source, PASS_VALUE);
        source.type = VT_UI8; ConvertToEveryTarget(&source, PASS_VALUE);
    }

    /* Every other source type to VT_I8 and VT_UI8. */
#define ADD_SCALAR(name, vartype, value) do { ExZeroBytes(&Sources[count], sizeof(SOURCE)); Sources[count].label = name; \
        Sources[count].type = vartype; Sources[count].bits = (ULONGLONG)(value); count++; } while (0)
#define ADD_REAL(name, vartype, value) do { ExZeroBytes(&Sources[count], sizeof(SOURCE)); Sources[count].label = name; \
        Sources[count].type = vartype; Sources[count].real = value; count++; } while (0)
    ADD_SCALAR("empty", VT_EMPTY, 0); ADD_SCALAR("null", VT_NULL, 0);
    ADD_SCALAR("i2:0", VT_I2, 0); ADD_SCALAR("i2:-1", VT_I2, 0xFFFF); ADD_SCALAR("i2:32767", VT_I2, 0x7FFF);
    ADD_SCALAR("i2:-32768", VT_I2, 0x8000);
    ADD_SCALAR("i4:0", VT_I4, 0); ADD_SCALAR("i4:-1", VT_I4, 0xFFFFFFFF); ADD_SCALAR("i4:max", VT_I4, 0x7FFFFFFF);
    ADD_SCALAR("i4:min", VT_I4, 0x80000000);
    for (index = 0; index < sizeof(RealInputs) / sizeof(RealInputs[0]); index++) {
        ADD_REAL(RealInputs[index].label, VT_R8, RealInputs[index].value);
    }
    ADD_REAL("r4:0.5", VT_R4, 0.5); ADD_REAL("r4:1.5", VT_R4, 1.5); ADD_REAL("r4:2.5", VT_R4, 2.5);
    ADD_REAL("r4:-2.5", VT_R4, -2.5); ADD_REAL("r4:16777216", VT_R4, 16777216.0); ADD_REAL("r4:1e10", VT_R4, 1e10);
    ADD_REAL("r4:4.6e18", VT_R4, 4.6e18); ADD_REAL("r4:-0.6", VT_R4, -0.6); ADD_REAL("r4:3e38", VT_R4, 3e38);
    ADD_REAL("date:0", VT_DATE, 0.0); ADD_REAL("date:36526.75", VT_DATE, 36526.75); ADD_REAL("date:-1.5", VT_DATE, -1.5);
    ADD_REAL("date:2958465.5", VT_DATE, 2958465.5); ADD_REAL("date:1e10", VT_DATE, 1e10);
    for (index = 0; index < sizeof(CyInputs) / sizeof(CyInputs[0]); index++) {
        ADD_SCALAR(CyInputs[index].label, VT_CY, CyInputs[index].value);
    }
    ADD_SCALAR("error", VT_ERROR, 0x80020004); ADD_SCALAR("bool:false", VT_BOOL, 0); ADD_SCALAR("bool:true", VT_BOOL, 0xFFFF);
    ADD_SCALAR("bool:1", VT_BOOL, 1); ADD_SCALAR("unknown:null", VT_UNKNOWN, 0);
    ADD_SCALAR("i1:-1", VT_I1, 0xFF); ADD_SCALAR("i1:127", VT_I1, 0x7F); ADD_SCALAR("i1:-128", VT_I1, 0x80);
    ADD_SCALAR("ui1:255", VT_UI1, 0xFF); ADD_SCALAR("ui2:65535", VT_UI2, 0xFFFF); ADD_SCALAR("ui4:max", VT_UI4, 0xFFFFFFFF);
    ADD_SCALAR("int:-5", VT_INT, 0xFFFFFFFB); ADD_SCALAR("uint:max", VT_UINT, 0xFFFFFFFF);
    ADD_SCALAR("record", VT_RECORD, 0); ADD_SCALAR("vt15", 15, 0); ADD_SCALAR("vector|i4", VT_VECTOR | VT_I4, 0);
    ADD_SCALAR("reserved|i8", VT_RESERVED | VT_I8, 0);
    for (decimalInput = DecimalInputs; decimalInput < DecimalInputs + sizeof(DecimalInputs) / sizeof(DecimalInputs[0]);
         decimalInput++) {
        ExZeroBytes(&Sources[count], sizeof(SOURCE));
        Sources[count].label = decimalInput->label; Sources[count].type = VT_DECIMAL; Sources[count].decimal = decimalInput;
        count++;
    }
    for (index = 0; index < sizeof(StringInputs) / sizeof(StringInputs[0]); index++) {
        ExZeroBytes(&Sources[count], sizeof(SOURCE));
        Sources[count].label = "bstr"; Sources[count].type = VT_BSTR; Sources[count].text = (const WCHAR *)StringInputs[index];
        count++;
    }
    for (index = 0; index <= OBJECT_COUNT; index++) {
        static const char *const ObjectLabels[] = { "object:i4", "object:bstr", "object:i8", "object:ui8", "object:r8",
                                                    "object:dispatch", "object:fails", "object:sfalse", "object:byrefi8",
                                                    "object:null" };
        ExZeroBytes(&Sources[count], sizeof(SOURCE));
        Sources[count].label = ObjectLabels[index]; Sources[count].type = VT_DISPATCH;
        Sources[count].object = index == OBJECT_COUNT ? -1 : (int)index;
        count++;
    }
#undef ADD_SCALAR
#undef ADD_REAL

    for (index = 0; index < count; index++) {
        static const LCID Locales[] = { LCID_ENGLISH_US, LCID_GERMAN, LCID_FRENCH };
        unsigned locale;
        for (locale = 0; locale < (Sources[index].type == VT_BSTR ? 3u : 1u); locale++) {
            SOURCE named = Sources[index];
            static TEXT label;
            if (Sources[index].type == VT_BSTR) {
                /* the label carries the text itself */
                static char labels[64][96];
                Reset(&label); Add(&label, "bstr:\"");
                AddWide(&label, named.text, WideLength(named.text)); AddCharacter(&label, '"');
                ExCopyBytes(labels[index % 64], label.data, (SIZE_T)label.length + 1 > 96 ? 95 : (SIZE_T)label.length + 1);
                labels[index % 64][95] = 0;
                named.label = labels[index % 64];
            }
            if (!IsXpDefectPair(&named, VT_I8, Locales[locale], VARIANT_NOUSEROVERRIDE))
                Convert(&named, PASS_VALUE, VT_I8, Locales[locale], VARIANT_NOUSEROVERRIDE);
            if (!IsXpDefectPair(&named, VT_UI8, Locales[locale], VARIANT_NOUSEROVERRIDE))
                Convert(&named, PASS_VALUE, VT_UI8, Locales[locale], VARIANT_NOUSEROVERRIDE);
        }
    }

    /* Objects whose value property is (or refers to) a 64-bit integer, to
       every target; VARIANT_NOVALUEPROP. */
    {
        static const int Objects[] = { OBJECT_I8_MINUS5, OBJECT_UI8_MAX, OBJECT_BYREF_I8 };
        unsigned object;
        for (object = 0; object < 3; object++) {
            SOURCE source;
            ExZeroBytes(&source, sizeof(source));
            source.label = Objects[object] == OBJECT_I8_MINUS5 ? "object:i8" :
                           Objects[object] == OBJECT_UI8_MAX ? "object:ui8" : "object:byrefi8";
            source.type = VT_DISPATCH; source.object = Objects[object];
            ConvertToEveryTarget(&source, PASS_VALUE);
            Convert(&source, PASS_VALUE, VT_I8, LCID_ENGLISH_US, VARIANT_NOVALUEPROP);
            Convert(&source, PASS_VALUE, VT_I4, LCID_ENGLISH_US, VARIANT_NOVALUEPROP);
        }
    }

    /* References: VT_BYREF|<type> and VT_BYREF|VT_VARIANT to a value. */
    {
        SOURCE source;
        static const DECIMAL_INPUT ReferencedDecimal = {1, 0, 0, 0, 35, "3.5"};
        ExZeroBytes(&source, sizeof(source));
        source.label = "i8:-5"; source.type = VT_I8; source.bits = (ULONGLONG)-5LL;
        ConvertToEveryTarget(&source, PASS_REFERENCE);
        ConvertToEveryTarget(&source, PASS_REFERENCE_TO_VARIANT);
        source.label = "ui8:max"; source.type = VT_UI8; source.bits = 0xFFFFFFFFFFFFFFFFULL;
        ConvertToEveryTarget(&source, PASS_REFERENCE);
        source.label = "i2:-2"; source.type = VT_I2; source.bits = 0xFFFE;
        Convert(&source, PASS_REFERENCE, VT_I8, LCID_ENGLISH_US, 0);
        Convert(&source, PASS_REFERENCE, VT_UI8, LCID_ENGLISH_US, 0);
        Convert(&source, PASS_REFERENCE_TO_VARIANT, VT_UI8, LCID_ENGLISH_US, 0);
        source.label = "r8:2.5"; source.type = VT_R8; source.real = 2.5;
        Convert(&source, PASS_REFERENCE, VT_I8, LCID_ENGLISH_US, 0);
        Convert(&source, PASS_REFERENCE_TO_VARIANT, VT_I8, LCID_ENGLISH_US, 0);
        source.label = "bstr:77"; source.type = VT_BSTR; source.text = L"77";
        Convert(&source, PASS_REFERENCE, VT_I8, LCID_ENGLISH_US, 0);
        Convert(&source, PASS_REFERENCE_TO_VARIANT, VT_UI8, LCID_ENGLISH_US, 0);
        source.label = "dec:3.5"; source.type = VT_DECIMAL; source.decimal = &ReferencedDecimal; source.text = NULL;
        Convert(&source, PASS_REFERENCE, VT_I8, LCID_ENGLISH_US, 0);
        Convert(&source, PASS_REFERENCE, VT_UI8, LCID_ENGLISH_US, 0);
        source.label = "object:i8"; source.type = VT_DISPATCH; source.object = OBJECT_I8_MINUS5; source.decimal = NULL;
        Convert(&source, PASS_REFERENCE, VT_I8, LCID_ENGLISH_US, 0);
        Convert(&source, PASS_REFERENCE, VT_BSTR, LCID_ENGLISH_US, 0);
        Convert(&source, PASS_REFERENCE_TO_VARIANT, VT_R8, LCID_ENGLISH_US, 0);
    }

    /* Special shapes, built by hand. */
    {
        static const struct { const char *label; VARTYPE type; } Shapes[] = {
            {"byref-null-i8", VT_BYREF | VT_I8}, {"byref-variant-to-byref-variant", VT_BYREF | VT_VARIANT},
            {"byref-variant-to-byref-i8", VT_BYREF | VT_VARIANT}, {"byref|array|i8-null", VT_BYREF | VT_ARRAY | VT_I8},
        };
        unsigned shape;
        for (shape = 0; shape < sizeof(Shapes) / sizeof(Shapes[0]); shape++) {
            unsigned target;
            for (target = 0; target < sizeof(Targets) / sizeof(Targets[0]); target++) {
                static TEXT xp, ex, name;
                const SIDE *sides[2];
                TEXT *texts[2];
                unsigned side;
                sides[0] = &g_xp; sides[1] = &g_ex; texts[0] = &xp; texts[1] = &ex;
                Reset(&xp); Reset(&ex); Reset(&name);
                Add(&name, Shapes[shape].label); Add(&name, "->"); AddHex(&name, Targets[target], 4);
                for (side = 0; side < 2; side++) {
                    VARIANT source, inner, result;
                    LONGLONG innerValue = -9;
                    SAFEARRAY *nullArray = NULL;
                    HRESULT hr;
                    if (sides[side]->module == NULL) continue;
                    ExZeroBytes(&source, sizeof(source)); ExZeroBytes(&inner, sizeof(inner)); ExZeroBytes(&result, sizeof(result));
                    source.vt = Shapes[shape].type;
                    if (shape == 1) { inner.vt = VT_BYREF | VT_VARIANT; inner.u.pvarVal = &result; source.u.pvarVal = &inner; }
                    if (shape == 2) { inner.vt = VT_BYREF | VT_I8; inner.u.pllVal = &innerValue; source.u.pvarVal = &inner; }
                    if (shape == 3) source.u.pparray = &nullArray;
                    hr = ((PFN_CHANGE_TYPE_EX)Routine(sides[side], "VariantChangeTypeEx"))(&result, &source,
                                                                                            LCID_ENGLISH_US, 0,
                                                                                            Targets[target]);
                    AddHResult(texts[side], hr);
                    if (EX_SUCCEEDED(hr)) { AddCharacter(texts[side], ' '); AddVariant(sides[side], texts[side], &result); }
                    if (EX_SUCCEEDED(hr)) SideVariantClear(sides[side], &result);
                }
                RecordCase("C", name.data, &xp, &ex);
            }
        }
    }

    /* Destinations: converting in place, and over a 64-bit value, an array
       of them, an array of VARIANTs holding one and a string. */
    {
        unsigned destinationKind;
        for (destinationKind = 0; destinationKind < 7; destinationKind++) {
            static const char *const Kinds[] = { "inplace-i8->bstr", "inplace-bstr->i8", "inplace-ui8->r8",
                                                 "over-i8:i4->i2", "over-array-i8:i4->bstr", "over-variants-i8:i4->ui8",
                                                 "over-bstr:i8->i4" };
            static TEXT xp, ex, name;
            const SIDE *sides[2];
            TEXT *texts[2];
            unsigned side;
            sides[0] = &g_xp; sides[1] = &g_ex; texts[0] = &xp; texts[1] = &ex;
            Reset(&xp); Reset(&ex); Reset(&name);
            Add(&name, Kinds[destinationKind]);
            for (side = 0; side < 2; side++) {
                VARIANT destination, source, *sourcePointer = &source;
                VARTYPE target = VT_I2;
                HRESULT hr;
                if (sides[side]->module == NULL) continue;
                ExZeroBytes(&destination, sizeof(destination)); ExZeroBytes(&source, sizeof(source));
                source.vt = VT_I4; source.u.lVal = 300;
                switch (destinationKind) {
                case 0: destination.vt = VT_I8; destination.u.llVal = -1234567; sourcePointer = &destination; target = VT_BSTR; break;
                case 1: destination.vt = VT_BSTR; destination.u.bstrVal = SideAllocString(sides[side], L"-9876543210");
                        sourcePointer = &destination; target = VT_I8; break;
                case 2: destination.vt = VT_UI8; destination.u.ullVal = 0x8000000000000001ULL; sourcePointer = &destination;
                        target = VT_R8; break;
                case 3: destination.vt = VT_I8; destination.u.llVal = 5; break;
                case 4: {
                    SAFEARRAYBOUND bound = { 3, 0 };
                    destination.vt = VT_ARRAY | VT_I8;
                    destination.u.parray = ((PFN_SA_CREATE)Routine(sides[side], "SafeArrayCreate"))(VT_I8, 1, &bound);
                    target = VT_BSTR;
                    break;
                }
                case 5: {
                    SAFEARRAYBOUND bound = { 2, 1 };
                    VARIANT *elements;
                    destination.vt = VT_ARRAY | VT_VARIANT;
                    destination.u.parray = ((PFN_SA_CREATE)Routine(sides[side], "SafeArrayCreate"))(VT_VARIANT, 1, &bound);
                    if (destination.u.parray != NULL) {
                        elements = (VARIANT *)destination.u.parray->pvData;
                        elements[0].vt = VT_I8; elements[0].u.llVal = 1;
                        elements[1].vt = VT_UI8; elements[1].u.ullVal = 2;
                    }
                    target = VT_UI8;
                    break;
                }
                default: destination.vt = VT_BSTR; destination.u.bstrVal = SideAllocString(sides[side], L"text");
                         source.vt = VT_I8; source.u.llVal = 77; target = VT_I4; break;
                }
                hr = ((PFN_CHANGE_TYPE_EX)Routine(sides[side], "VariantChangeTypeEx"))(&destination, sourcePointer,
                                                                                        LCID_ENGLISH_US, 0, target);
                AddHResult(texts[side], hr); AddCharacter(texts[side], ' ');
                AddVariant(sides[side], texts[side], &destination);
                SideVariantClear(sides[side], &destination);
            }
            RecordCase("C", name.data, &xp, &ex);
        }
    }

    /* 64-bit integers to text with VARIANT_USE_NLS in five locales, and
       VariantChangeType (the user's locale). */
    {
        static const LCID NlsLocales[] = { LCID_ENGLISH_US, LCID_GERMAN, LCID_FRENCH, LCID_JAPANESE, LCID_RUSSIAN };
        for (index = 0; index < sizeof(BitsInputs) / sizeof(BitsInputs[0]); index++) {
            unsigned locale;
            SOURCE source;
            ExZeroBytes(&source, sizeof(source));
            source.label = BitsInputs[index].label; source.bits = BitsInputs[index].value;
            for (locale = 0; locale < 5; locale++) {
                source.type = VT_I8;
                if (!IsXpDefectPair(&source, VT_BSTR, NlsLocales[locale], VARIANT_USE_NLS | VARIANT_NOUSEROVERRIDE))
                    Convert(&source, PASS_VALUE, VT_BSTR, NlsLocales[locale], VARIANT_USE_NLS | VARIANT_NOUSEROVERRIDE);
                source.type = VT_UI8;
                Convert(&source, PASS_VALUE, VT_BSTR, NlsLocales[locale], VARIANT_USE_NLS | VARIANT_NOUSEROVERRIDE);
            }
            /* with user overrides: the user's own settings of the locale */
            source.type = VT_I8;
            Convert(&source, PASS_VALUE, VT_BSTR, LCID_ENGLISH_US, VARIANT_USE_NLS);
            {
                typedef HRESULT (WINAPI *PFN_CHANGE_TYPE)(VARIANT *, const VARIANT *, USHORT, VARTYPE);
                static TEXT xp, ex, name;
                const SIDE *sides[2];
                TEXT *texts[2];
                unsigned side;
                sides[0] = &g_xp; sides[1] = &g_ex; texts[0] = &xp; texts[1] = &ex;
                Reset(&xp); Reset(&ex); Reset(&name);
                Add(&name, "VariantChangeType:ui8:"); Add(&name, BitsInputs[index].label); Add(&name, "->i4");
                for (side = 0; side < 2; side++) {
                    VARIANT result, value;
                    HRESULT hr;
                    if (sides[side]->module == NULL) continue;
                    ExZeroBytes(&result, sizeof(result)); ExZeroBytes(&value, sizeof(value));
                    value.vt = VT_UI8; value.u.ullVal = BitsInputs[index].value;
                    hr = ((PFN_CHANGE_TYPE)Routine(sides[side], "VariantChangeType"))(&result, &value, 0, VT_I4);
                    AddHResult(texts[side], hr);
                    if (EX_SUCCEEDED(hr)) { AddCharacter(texts[side], ' '); AddVariant(sides[side], texts[side], &result); }
                }
                RecordCase("C", name.data, &xp, &ex);
            }
        }
    }
}

/*===========================================================================
  Section D -- VariantClear, VariantCopy, VariantCopyInd.
===========================================================================*/

/* Build one of the test VARIANTs on a side (arrays from that side's
   SafeArray routines). Shapes:
     0 VT_I8          1 VT_UI8           2 VT_BYREF|VT_I8      3 VT_ARRAY|VT_I8
     4 VT_ARRAY|VT_VARIANT holding I8, UI8, a string and an array of I8
     5 VT_VECTOR|VT_I8 (illegal)          6 VT_RESERVED|VT_UI8 (illegal)
     7 VT_ARRAY|VT_BYREF|VT_I8            8 VT_BYREF|VT_VARIANT to VT_I8
     9 VT_BYREF|VT_ARRAY|VT_VARIANT (holding I8)               10 VT_BSTR */
#define SHAPE_COUNT 11
static LONGLONG g_referencedI8 = -42;
static VARIANT  g_referencedVariant;

static void BuildShape(const SIDE *side, unsigned shape, VARIANT *variant, SAFEARRAY **keepAlive)
{
    PFN_SA_CREATE create = (PFN_SA_CREATE)Routine(side, "SafeArrayCreate");
    SAFEARRAYBOUND bound = { 3, 0 };
    ExZeroBytes(variant, sizeof(*variant));
    *keepAlive = NULL;
    switch (shape) {
    case 0: variant->vt = VT_I8; variant->u.llVal = -2; break;
    case 1: variant->vt = VT_UI8; variant->u.ullVal = 0xFEDCBA9876543210ULL; break;
    case 2: variant->vt = VT_BYREF | VT_I8; variant->u.pllVal = &g_referencedI8; break;
    case 3: case 7: {
        SAFEARRAY *array = create(VT_I8, 1, &bound);
        if (array != NULL) {
            ((LONGLONG *)array->pvData)[0] = 1; ((LONGLONG *)array->pvData)[1] = -1;
            ((LONGLONG *)array->pvData)[2] = 0x123456789ABCLL;
        }
        if (shape == 3) { variant->vt = VT_ARRAY | VT_I8; variant->u.parray = array; }
        else { *keepAlive = array; variant->vt = VT_ARRAY | VT_BYREF | VT_I8; variant->u.pparray = keepAlive; }
        break;
    }
    case 4: case 9: {
        SAFEARRAY *array = create(VT_VARIANT, 1, &bound), *inner;
        SAFEARRAYBOUND innerBound = { 2, 5 };
        if (array != NULL) {
            VARIANT *elements = (VARIANT *)array->pvData;
            elements[0].vt = VT_I8; elements[0].u.llVal = -3;
            elements[1].vt = VT_BSTR; elements[1].u.bstrVal = SideAllocString(side, L"elem");
            inner = create(VT_I8, 1, &innerBound);
            if (inner != NULL) { ((LONGLONG *)inner->pvData)[0] = 7; ((LONGLONG *)inner->pvData)[1] = 8; }
            elements[2].vt = VT_ARRAY | VT_I8; elements[2].u.parray = inner;
        }
        if (shape == 4) { variant->vt = VT_ARRAY | VT_VARIANT; variant->u.parray = array; }
        else { *keepAlive = array; variant->vt = VT_ARRAY | VT_BYREF | VT_VARIANT; variant->u.pparray = keepAlive; }
        break;
    }
    case 5: variant->vt = VT_VECTOR | VT_I8; break;
    case 6: variant->vt = VT_RESERVED | VT_UI8; break;
    case 8:
        ExZeroBytes(&g_referencedVariant, sizeof(g_referencedVariant));
        g_referencedVariant.vt = VT_I8; g_referencedVariant.u.llVal = 0x7FFFFFFFFFFFFFFFLL;
        variant->vt = VT_BYREF | VT_VARIANT; variant->u.pvarVal = &g_referencedVariant;
        break;
    default: variant->vt = VT_BSTR; variant->u.bstrVal = SideAllocString(side, L"plain"); break;
    }
}

/* Release what BuildShape made that the VARIANT itself does not own. */
static void ReleaseShape(const SIDE *side, VARIANT *variant, SAFEARRAY *keepAlive)
{
    if ((variant->vt & VT_BYREF) == 0 && variant->vt != (VT_VECTOR | VT_I8) && variant->vt != (VT_RESERVED | VT_UI8))
        SideVariantClear(side, variant);
    if (keepAlive != NULL) ((PFN_SA_ARRAY)Routine(side, "SafeArrayDestroy"))(keepAlive);
}

static void RunVariantRoutines(void)
{
    unsigned shape, destinationShape, operation;
    for (operation = 0; operation < 3; operation++) {
        static const char *const Operations[] = { "VariantClear", "VariantCopy", "VariantCopyInd" };
        for (shape = 0; shape < SHAPE_COUNT; shape++)
            for (destinationShape = 0; destinationShape < (operation == 0 ? 1u : 4u); destinationShape++) {
                static TEXT xp, ex, name;
                const SIDE *sides[2];
                TEXT *texts[2];
                unsigned side;
                sides[0] = &g_xp; sides[1] = &g_ex; texts[0] = &xp; texts[1] = &ex;
                Reset(&xp); Reset(&ex); Reset(&name);
                Add(&name, Operations[operation]); Add(&name, "(shape"); AddDecimal(&name, shape);
                if (operation != 0) { Add(&name, ",dest"); AddDecimal(&name, destinationShape); }
                AddCharacter(&name, ')');
                for (side = 0; side < 2; side++) {
                    VARIANT source, destination;
                    SAFEARRAY *keepSource, *keepDestination = NULL;
                    HRESULT hr;
                    if (sides[side]->module == NULL) continue;
                    BuildShape(sides[side], shape, &source, &keepSource);
                    if (operation == 0) {
                        hr = SideVariantClear(sides[side], &source);
                        AddHResult(texts[side], hr); Add(texts[side], " after="); AddHex(texts[side], source.vt, 4);
                    } else {
                        /* destinations: empty, VT_I8, an array of VARIANTs holding I8, a string */
                        static const unsigned DestinationShapes[] = { 0xFFFF, 0, 4, 10 };
                        if (DestinationShapes[destinationShape] == 0xFFFF) ExZeroBytes(&destination, sizeof(destination));
                        else BuildShape(sides[side], DestinationShapes[destinationShape], &destination, &keepDestination);
                        hr = ((PFN_VARIANT_COPY)Routine(sides[side], Operations[operation]))(&destination, &source);
                        AddHResult(texts[side], hr); AddCharacter(texts[side], ' ');
                        AddVariant(sides[side], texts[side], &destination);
                        SideVariantClear(sides[side], &destination);
                        if (keepDestination != NULL) ((PFN_SA_ARRAY)Routine(sides[side], "SafeArrayDestroy"))(keepDestination);
                    }
                    if (operation != 0 || EX_FAILED(hr)) ReleaseShape(sides[side], &source, keepSource);
                    else if (keepSource != NULL) ((PFN_SA_ARRAY)Routine(sides[side], "SafeArrayDestroy"))(keepSource);
                }
                RecordCase("D", name.data, &xp, &ex);
            }
    }

    /* VariantCopyInd in place. */
    for (shape = 0; shape < SHAPE_COUNT; shape++) {
        static TEXT xp, ex, name;
        const SIDE *sides[2];
        TEXT *texts[2];
        unsigned side;
        sides[0] = &g_xp; sides[1] = &g_ex; texts[0] = &xp; texts[1] = &ex;
        Reset(&xp); Reset(&ex); Reset(&name);
        Add(&name, "VariantCopyInd-inplace(shape"); AddDecimal(&name, shape); AddCharacter(&name, ')');
        for (side = 0; side < 2; side++) {
            VARIANT variant;
            SAFEARRAY *keep;
            HRESULT hr;
            if (sides[side]->module == NULL) continue;
            BuildShape(sides[side], shape, &variant, &keep);
            hr = ((PFN_VARIANT_COPY)Routine(sides[side], "VariantCopyInd"))(&variant, &variant);
            AddHResult(texts[side], hr); AddCharacter(texts[side], ' ');
            AddVariant(sides[side], texts[side], &variant);
            ReleaseShape(sides[side], &variant, keep);
        }
        RecordCase("D", name.data, &xp, &ex);
    }
}

/*===========================================================================
  Section E -- SafeArrays.
===========================================================================*/
static void RunSafeArrays(void)
{
    static const VARTYPE ElementTypes[] = { VT_I8, VT_UI8, VT_INT_PTR, VT_UINT_PTR, VT_I4, VT_VARIANT };
    unsigned type, creator;
    for (type = 0; type < sizeof(ElementTypes) / sizeof(ElementTypes[0]); type++)
        for (creator = 0; creator < 4; creator++) {
            static const char *const Creators[] = { "SafeArrayCreate", "SafeArrayCreateEx", "SafeArrayCreateVector",
                                                    "SafeArrayCreateVectorEx" };
            static TEXT xp, ex, name;
            const SIDE *sides[2];
            TEXT *texts[2];
            unsigned side;
            sides[0] = &g_xp; sides[1] = &g_ex; texts[0] = &xp; texts[1] = &ex;
            Reset(&xp); Reset(&ex); Reset(&name);
            Add(&name, Creators[creator]); AddCharacter(&name, '('); AddHex(&name, ElementTypes[type], 4); AddCharacter(&name, ')');
            for (side = 0; side < 2; side++) {
                SAFEARRAYBOUND bounds[2] = { { 3, 2 }, { 2, -1 } };
                SAFEARRAY *array, *copy = NULL;
                LONG indices[2] = { 3, 0 };
                BYTE value[16];
                HRESULT hr;
                if (sides[side]->module == NULL) continue;
                if (creator == 0) array = ((PFN_SA_CREATE)Routine(sides[side], Creators[creator]))(ElementTypes[type], 2, bounds);
                else if (creator == 1) array = ((PFN_SA_CREATE_EX)Routine(sides[side], Creators[creator]))(ElementTypes[type], 2, bounds, NULL);
                else if (creator == 2) array = ((PFN_SA_CREATE_VECTOR)Routine(sides[side], Creators[creator]))(ElementTypes[type], 4, 3);
                else array = ((PFN_SA_CREATE_VECTOR_EX)Routine(sides[side], Creators[creator]))(ElementTypes[type], 4, 3, NULL);
                if (array == NULL) { Add(texts[side], "NULL"); continue; }
                if (creator >= 2) indices[0] = 5;
                /* put a value, read it back, copy, redim, destroy */
                ExZeroBytes(value, sizeof(value));
                if (ElementTypes[type] == VT_VARIANT) {
                    ((VARIANT *)value)->vt = VT_I8; ((VARIANT *)value)->u.llVal = -123456789012LL;
                } else {
                    *(ULONGLONG *)value = 0x8877665544332211ULL;
                }
                hr = ((PFN_SA_ELEMENT)Routine(sides[side], "SafeArrayPutElement"))(array, indices, value);
                Add(texts[side], "put:"); AddHResult(texts[side], hr);
                ExZeroBytes(value, sizeof(value));
                hr = ((PFN_SA_ELEMENT)Routine(sides[side], "SafeArrayGetElement"))(array, indices, value);
                Add(texts[side], " get:"); AddHResult(texts[side], hr); AddCharacter(texts[side], ' ');
                if (ElementTypes[type] == VT_VARIANT) {
                    AddVariant(sides[side], texts[side], (VARIANT *)value);
                    SideVariantClear(sides[side], (VARIANT *)value);
                } else {
                    AddHex(texts[side], *(ULONGLONG *)value, 16);
                }
                Add(texts[side], " array:"); AddArray(sides[side], texts[side], array);
                hr = ((PFN_SA_COPY)Routine(sides[side], "SafeArrayCopy"))(array, &copy);
                Add(texts[side], " copy:"); AddHResult(texts[side], hr); AddCharacter(texts[side], ' ');
                AddArray(sides[side], texts[side], copy);
                if (copy != NULL) {
                    SAFEARRAYBOUND smaller = { 1, 2 };
                    hr = ((PFN_SA_REDIM)Routine(sides[side], "SafeArrayRedim"))(copy, &smaller);
                    Add(texts[side], " redim:"); AddHResult(texts[side], hr); AddCharacter(texts[side], ' ');
                    AddArray(sides[side], texts[side], copy);
                    hr = ((PFN_SA_ARRAY)Routine(sides[side], "SafeArrayDestroy"))(copy);
                    Add(texts[side], " destroycopy:"); AddHResult(texts[side], hr);
                }
                hr = ((PFN_SA_ARRAY)Routine(sides[side], "SafeArrayDestroyData"))(array);
                Add(texts[side], " destroydata:"); AddHResult(texts[side], hr);
                hr = ((PFN_SA_ARRAY)Routine(sides[side], "SafeArrayDestroy"))(array);
                Add(texts[side], " destroy:"); AddHResult(texts[side], hr);
            }
            RecordCase("E", name.data, &xp, &ex);
        }

    /* Vectors of every element type, valid or not: the features and the
       element type each records -- XP's SafeArrayCreateVector records the
       type of every vector it makes, Windows 2000's of none -- through
       both creators, and what SafeArrayCopy makes of them. */
    {
        static const VARTYPE VectorTypes[] = {
            VT_EMPTY, VT_NULL, VT_I2, VT_I4, VT_R4, VT_R8, VT_CY, VT_DATE, VT_BSTR, VT_DISPATCH, VT_ERROR, VT_BOOL,
            VT_VARIANT, VT_UNKNOWN, VT_DECIMAL, 15, VT_I1, VT_UI1, VT_UI2, VT_UI4, VT_I8, VT_UI8, VT_INT, VT_UINT,
            VT_RECORD, VT_INT_PTR, VT_UINT_PTR, VT_BYREF | VT_I4, VT_ARRAY | VT_I4,
        };
        for (type = 0; type < sizeof(VectorTypes) / sizeof(VectorTypes[0]); type++)
            for (creator = 0; creator < 2; creator++) {
                static TEXT xp, ex, name;
                const SIDE *sides[2];
                TEXT *texts[2];
                unsigned side;
                sides[0] = &g_xp; sides[1] = &g_ex; texts[0] = &xp; texts[1] = &ex;
                Reset(&xp); Reset(&ex); Reset(&name);
                Add(&name, creator == 0 ? "vector:SafeArrayCreateVector(" : "vector:SafeArrayCreateVectorEx(");
                AddHex(&name, VectorTypes[type], 4); AddCharacter(&name, ')');
                for (side = 0; side < 2; side++) {
                    SAFEARRAY *vector, *copy = NULL;
                    HRESULT hr;
                    if (sides[side]->module == NULL) continue;
                    if (creator == 0)
                        vector = ((PFN_SA_CREATE_VECTOR)Routine(sides[side], "SafeArrayCreateVector"))(VectorTypes[type], 1, 2);
                    else
                        vector = ((PFN_SA_CREATE_VECTOR_EX)Routine(sides[side], "SafeArrayCreateVectorEx"))(VectorTypes[type],
                                                                                                         1, 2, NULL);
                    if (vector == NULL) { Add(texts[side], "NULL"); continue; }
                    AddArrayShape(sides[side], texts[side], vector);
                    hr = ((PFN_SA_COPY)Routine(sides[side], "SafeArrayCopy"))(vector, &copy);
                    Add(texts[side], " copy:"); AddHResult(texts[side], hr);
                    if (copy != NULL) {
                        AddCharacter(texts[side], ' '); AddArrayShape(sides[side], texts[side], copy);
                        hr = ((PFN_SA_ARRAY)Routine(sides[side], "SafeArrayDestroy"))(copy);
                        Add(texts[side], " destroycopy:"); AddHResult(texts[side], hr);
                    }
                    hr = ((PFN_SA_ARRAY)Routine(sides[side], "SafeArrayDestroy"))(vector);
                    Add(texts[side], " destroy:"); AddHResult(texts[side], hr);
                }
                RecordCase("E", name.data, &xp, &ex);
            }
    }

    /* Arrays of VARIANTs holding 64-bit values: CopyData over such an
       array, a locked array, Redim dropping an array of I8, elements put
       over a 64-bit element. */
    {
        static TEXT xp, ex;
        const SIDE *sides[2];
        TEXT *texts[2];
        unsigned side;
        sides[0] = &g_xp; sides[1] = &g_ex; texts[0] = &xp; texts[1] = &ex;
        Reset(&xp); Reset(&ex);
        for (side = 0; side < 2; side++) {
            VARIANT source, destination;
            SAFEARRAY *keep, *keepDestination;
            SAFEARRAYBOUND smaller = { 1, 0 };
            LONG index = 1;
            VARIANT element;
            HRESULT hr;
            if (sides[side]->module == NULL) continue;
            BuildShape(sides[side], 4, &source, &keep);
            BuildShape(sides[side], 4, &destination, &keepDestination);
            hr = ((PFN_SA_COPY_DATA)Routine(sides[side], "SafeArrayCopyData"))(source.u.parray, destination.u.parray);
            Add(texts[side], "copydata:"); AddHResult(texts[side], hr); AddCharacter(texts[side], ' ');
            AddArray(sides[side], texts[side], destination.u.parray);
            ExZeroBytes(&element, sizeof(element)); element.vt = VT_UI8; element.u.ullVal = 0x0102030405060708ULL;
            hr = ((PFN_SA_ELEMENT)Routine(sides[side], "SafeArrayPutElement"))(destination.u.parray, &index, &element);
            Add(texts[side], " putover:"); AddHResult(texts[side], hr);
            index = 0;
            hr = ((PFN_SA_ELEMENT)Routine(sides[side], "SafeArrayPutElement"))(destination.u.parray, &index, &element);
            Add(texts[side], " putover0:"); AddHResult(texts[side], hr); AddCharacter(texts[side], ' ');
            AddArray(sides[side], texts[side], destination.u.parray);
            ((PFN_SA_ARRAY)Routine(sides[side], "SafeArrayLock"))(destination.u.parray);
            hr = ((PFN_SA_ARRAY)Routine(sides[side], "SafeArrayDestroy"))(destination.u.parray);
            Add(texts[side], " destroylocked:"); AddHResult(texts[side], hr);
            hr = ((PFN_SA_REDIM)Routine(sides[side], "SafeArrayRedim"))(destination.u.parray, &smaller);
            Add(texts[side], " redimlocked:"); AddHResult(texts[side], hr);
            ((PFN_SA_ARRAY)Routine(sides[side], "SafeArrayUnlock"))(destination.u.parray);
            hr = ((PFN_SA_REDIM)Routine(sides[side], "SafeArrayRedim"))(destination.u.parray, &smaller);
            Add(texts[side], " redim:"); AddHResult(texts[side], hr); AddCharacter(texts[side], ' ');
            AddArray(sides[side], texts[side], destination.u.parray);
            hr = SideVariantClear(sides[side], &destination);
            Add(texts[side], " clear:"); AddHResult(texts[side], hr);
            hr = SideVariantClear(sides[side], &source);
            Add(texts[side], " clearsource:"); AddHResult(texts[side], hr);
            (void)keep; (void)keepDestination;
        }
        RecordCase("E", "variants-holding-i8", &xp, &ex);
    }
}

/*===========================================================================
  Section F -- XP's defects that ExOleaut corrects (exoleaut_int64.c), and
  references: what Windows 2000's own oleaut32 answers for the same request
  in a type it has always had.
===========================================================================*/

/* One conversion routine through both sides, the system's result checked;
   `size` is the size of the routine's output. */
static void ValueCheck(const char *name, const char *expected, const char *function, ARGUMENT_KIND kind,
                       double real, ULONGLONG bits, const void *pointer, ULONG size, const char *xpLabel)
{
    static TEXT xp, ex;
    Reset(&xp); Reset(&ex);
    if (g_xp.module != NULL) CallDirect(&g_xp, function, kind, real, bits, pointer, size, &xp);
    CallDirect(&g_ex, function, kind, real, bits, pointer, size, &ex);
    RecordCheck(name, &ex, expected, &xp, xpLabel);
}

static void DefectCheck(const char *name, const char *expected, const char *function, ARGUMENT_KIND kind,
                        double real, ULONGLONG bits, const void *pointer)
{
    ValueCheck(name, expected, function, kind, real, bits, pointer, 8, " XP(defect)=");
}

/* VarBstrFromI8 through one side; the string is released afterwards. */
static void StringFromI8(const SIDE *side, LONGLONG value, LCID lcid, ULONG flags, TEXT *text)
{
    BSTR result = NULL;
    HRESULT hr = ((PFN_64_TO_STRING)Routine(side, "VarBstrFromI8"))((ULONGLONG)value, lcid, flags, &result);
    AddHResult(text, hr);
    if (EX_SUCCEEDED(hr)) { AddCharacter(text, ' '); AddScalar(side, text, VT_BSTR, &result); }
    if (EX_SUCCEEDED(hr) && result != NULL) {
        VARIANT holder;
        ExZeroBytes(&holder, sizeof(holder));
        holder.vt = VT_BSTR; holder.u.bstrVal = result;
        SideVariantClear(side, &holder);
    }
}

static void StringDefectCheck(const char *name, const char *expected, LONGLONG value, LCID lcid, ULONG flags)
{
    static TEXT xp, ex;
    Reset(&xp); Reset(&ex);
    if (g_xp.module != NULL) StringFromI8(&g_xp, value, lcid, flags, &xp);
    StringFromI8(&g_ex, value, lcid, flags, &ex);
    RecordCheck(name, &ex, expected, &xp, " XP(defect)=");
}

/* VariantChangeTypeEx through both sides (section C's text, object
   reference counts included). */
static void ChangeTypeDefectCheck(const char *name, const char *expected, VARTYPE sourceType, ULONGLONG bits,
                                  VARTYPE target, LCID lcid, USHORT flags)
{
    static TEXT xp, ex;
    SOURCE source;
    ExZeroBytes(&source, sizeof(source));
    source.label = name; source.type = sourceType; source.bits = bits;
    Reset(&xp); Reset(&ex);
    if (g_xp.module != NULL) ConvertOnce(&g_xp, &source, PASS_VALUE, target, lcid, flags, &xp);
    ConvertOnce(&g_ex, &source, PASS_VALUE, target, lcid, flags, &ex);
    RecordCheck(name, &ex, expected, &xp, " XP(defect)=");
}

static void RunDefectChecks(void)
{
    static const DECIMAL_INPUT MinusFive = {0, 0x80, 0, 0, 5, "-5"};
    static const DECIMAL_INPUT MinusTwoTo32 = {0, 0x80, 0, 1, 0, "-2^32"};
    static const DECIMAL_INPUT MinusTwoTo63 = {0, 0x80, 0, 0x80000000, 0, "-2^63"};
    static const DECIMAL_INPUT TenToThe20Scale1 = {1, 0, 0x5, 0x6BC75E2D, 0x63100000, "1e20/10"};
    DECIMAL decimal;

    /* 1. VarBstrFromI8 below -(2^32 - 1). */
    StringDefectCheck("VarBstrFromI8(-4294967296)", "hr=00000000 \"-4294967296\"/22", -4294967296LL, LCID_ENGLISH_US, 0);
    StringDefectCheck("VarBstrFromI8(-4294967297)", "hr=00000000 \"-4294967297\"/22", -4294967297LL, LCID_ENGLISH_US, 0);
    StringDefectCheck("VarBstrFromI8(-1234567890123)", "hr=00000000 \"-1234567890123\"/28", -1234567890123LL,
                      LCID_ENGLISH_US, 0);
    StringDefectCheck("VarBstrFromI8(-2^63)", "hr=00000000 \"-9223372036854775808\"/40",
                      (LONGLONG)0x8000000000000000ULL, LCID_ENGLISH_US, 0);
    StringDefectCheck("VarBstrFromI8(-922337203685477)", "hr=00000000 \"-922337203685477\"/32", -922337203685477LL,
                      LCID_ENGLISH_US, 0);

    /* 2. VarUI8FromR8 / R4 / Date from 2^63 to 2^64. */
    DefectCheck("VarUI8FromR8(1e19)", "hr=00000000 8AC7230489E80000", "VarUI8FromR8", ARG_DOUBLE, 1e19, 0, NULL);
    DefectCheck("VarUI8FromR8(1.2e19)", "hr=00000000 A688906BD8B00000", "VarUI8FromR8", ARG_DOUBLE, 1.2e19, 0, NULL);
    DefectCheck("VarUI8FromR8(2^64-2048)", "hr=00000000 FFFFFFFFFFFFF800", "VarUI8FromR8", ARG_DOUBLE,
                18446744073709549568.0, 0, NULL);
    DefectCheck("VarUI8FromR8(2^63)", "hr=00000000 8000000000000000", "VarUI8FromR8", ARG_DOUBLE,
                9223372036854775808.0, 0, NULL);
    DefectCheck("VarUI8FromDate(1e19)", "hr=00000000 8AC7230489E80000", "VarUI8FromDate", ARG_DOUBLE, 1e19, 0, NULL);
    DefectCheck("VarUI8FromR4(1e19)", "hr=00000000 8AC7230000000000", "VarUI8FromR4", ARG_FLOAT, 1e19, 0, NULL);
    DefectCheck("VarUI8FromR4(1.5e19)", "hr=00000000 D02AB50000000000", "VarUI8FromR4", ARG_FLOAT, 1.5e19, 0, NULL);

    /* 3. VarUI8FromDec of a negative value with a zero half; and a scaled
          DECIMAL of 2^63 or more (through the double, defect 2). */
    ExZeroBytes(&decimal, sizeof(decimal)); decimal.sign = MinusFive.sign; decimal.Lo32 = MinusFive.lo;
    DefectCheck("VarUI8FromDec(-5)", "hr=8002000A", "VarUI8FromDec", ARG_POINTER, 0, 0, &decimal);
    ExZeroBytes(&decimal, sizeof(decimal)); decimal.sign = MinusTwoTo32.sign; decimal.Mid32 = MinusTwoTo32.mid;
    DefectCheck("VarUI8FromDec(-2^32)", "hr=8002000A", "VarUI8FromDec", ARG_POINTER, 0, 0, &decimal);
    ExZeroBytes(&decimal, sizeof(decimal)); decimal.sign = MinusTwoTo63.sign; decimal.Mid32 = MinusTwoTo63.mid;
    DefectCheck("VarUI8FromDec(-2^63)", "hr=8002000A", "VarUI8FromDec", ARG_POINTER, 0, 0, &decimal);
    ExZeroBytes(&decimal, sizeof(decimal)); decimal.scale = TenToThe20Scale1.scale; decimal.Hi32 = TenToThe20Scale1.hi;
    decimal.Mid32 = TenToThe20Scale1.mid; decimal.Lo32 = TenToThe20Scale1.lo;
    DefectCheck("VarUI8FromDec(1e20,scale1)", "hr=00000000 8AC7230489E80000", "VarUI8FromDec", ARG_POINTER, 0, 0, &decimal);

    /* 4. VarI8FromCy of a negative amount or one of 429 496.7296 or more:
          truncated, then rounded half to even. */
    {
        static const struct { ULONGLONG amount; const char *name, *expected; } Amounts[] = {
            {(ULONGLONG)-10000LL,   "VarI8FromCy(-1)",       "hr=00000000 FFFFFFFFFFFFFFFF"},
            {(ULONGLONG)-1LL,       "VarI8FromCy(-0.0001)",  "hr=00000000 0000000000000000"},
            {(ULONGLONG)-4000LL,    "VarI8FromCy(-0.4)",     "hr=00000000 0000000000000000"},
            {(ULONGLONG)-5000LL,    "VarI8FromCy(-0.5)",     "hr=00000000 0000000000000000"},
            {(ULONGLONG)-6000LL,    "VarI8FromCy(-0.6)",     "hr=00000000 FFFFFFFFFFFFFFFF"},
            {(ULONGLONG)-15000LL,   "VarI8FromCy(-1.5)",     "hr=00000000 FFFFFFFFFFFFFFFE"},
            {(ULONGLONG)-25000LL,   "VarI8FromCy(-2.5)",     "hr=00000000 FFFFFFFFFFFFFFFE"},
            {(ULONGLONG)-25001LL,   "VarI8FromCy(-2.5001)",  "hr=00000000 FFFFFFFFFFFFFFFD"},
            {(ULONGLONG)-1280000LL, "VarI8FromCy(-128)",     "hr=00000000 FFFFFFFFFFFFFF80"},
            {0x100000000ULL,        "VarI8FromCy(429496.7296)", "hr=00000000 0000000000068DB9"},
            {5000000000ULL,         "VarI8FromCy(500000)",   "hr=00000000 000000000007A120"},
            {5000005000ULL,         "VarI8FromCy(500000.5)", "hr=00000000 000000000007A120"},
            {5000015000ULL,         "VarI8FromCy(500001.5)", "hr=00000000 000000000007A122"},
            {123456789012345ULL,    "VarI8FromCy(12345678901.2345)", "hr=00000000 00000002DFDC1C35"},
            {0x7FFFFFFFFFFFFFFFULL, "VarI8FromCy(cy-max)",   "hr=00000000 000346DC5D638866"},
            {0x8000000000000000ULL, "VarI8FromCy(cy-min)",   "hr=00000000 FFFCB923A29C779A"},
        };
        /* Windows 2000's own VarI4FromCy (and XP's) round the same amounts
           that way: the reference for the corrected VarI8FromCy. */
        static const struct { ULONGLONG amount; const char *name, *expected; } References[] = {
            {(ULONGLONG)-10000LL, "reference:VarI4FromCy(-1)",   "hr=00000000 FFFFFFFF"},
            {(ULONGLONG)-4000LL,  "reference:VarI4FromCy(-0.4)", "hr=00000000 00000000"},
            {(ULONGLONG)-5000LL,  "reference:VarI4FromCy(-0.5)", "hr=00000000 00000000"},
            {(ULONGLONG)-25000LL, "reference:VarI4FromCy(-2.5)", "hr=00000000 FFFFFFFE"},
            {0x100000000ULL,      "reference:VarI4FromCy(429496.7296)", "hr=00000000 00068DB9"},
            {5000000000ULL,       "reference:VarI4FromCy(500000)",      "hr=00000000 0007A120"},
            {5000005000ULL,       "reference:VarI4FromCy(500000.5)",    "hr=00000000 0007A120"},
        };
        unsigned index;
        for (index = 0; index < sizeof(Amounts) / sizeof(Amounts[0]); index++)
            DefectCheck(Amounts[index].name, Amounts[index].expected, "VarI8FromCy", ARG_64, 0, Amounts[index].amount, NULL);
        for (index = 0; index < sizeof(References) / sizeof(References[0]); index++)
            ValueCheck(References[index].name, References[index].expected, "VarI4FromCy", ARG_64, 0,
                       References[index].amount, NULL, 4, " XP=");
        ChangeTypeDefectCheck("VariantChangeTypeEx(cy:-1->i8)", "hr=00000000 vt=0014 FFFFFFFFFFFFFFFF refs=1111111111",
                              VT_CY, (ULONGLONG)-10000LL, VT_I8, LCID_ENGLISH_US, 0);
        ChangeTypeDefectCheck("VariantChangeTypeEx(cy:500000->i8)", "hr=00000000 vt=0014 000000000007A120 refs=1111111111",
                              VT_CY, 5000000000ULL, VT_I8, LCID_ENGLISH_US, 0);
    }

    /* 5. Negative numbers with en-US's conventions without user overrides
          (LOCALE_USE_NLS | LOCALE_NOUSEROVERRIDE). */
    StringDefectCheck("VarBstrFromI8(-1,en-US,nls+nouseroverride)", "hr=00000000 \"-1\"/4", -1LL, LCID_ENGLISH_US,
                      LOCALE_USE_NLS | LOCALE_NOUSEROVERRIDE);
    StringDefectCheck("VarBstrFromI8(-1234567,en-US,nls+nouseroverride)", "hr=00000000 \"-1,234,567\"/20", -1234567LL,
                      LCID_ENGLISH_US, LOCALE_USE_NLS | LOCALE_NOUSEROVERRIDE);
    StringDefectCheck("VarBstrFromI8(-2^63,en-US,nls+nouseroverride)",
                      "hr=00000000 \"-9,223,372,036,854,775,808\"/52", (LONGLONG)0x8000000000000000ULL, LCID_ENGLISH_US,
                      LOCALE_USE_NLS | LOCALE_NOUSEROVERRIDE);
    ChangeTypeDefectCheck("VariantChangeTypeEx(i8:-1234567->bstr,en-US,nls+nouseroverride)",
                          "hr=00000000 vt=0008 \"-1,234,567\"/20 refs=1111111111", VT_I8, (ULONGLONG)-1234567LL, VT_BSTR,
                          LCID_ENGLISH_US, VARIANT_USE_NLS | VARIANT_NOUSEROVERRIDE);
}

/*===========================================================================
  Section G -- SetOaNoCache and the BSTR routines once it is on.
===========================================================================*/
typedef void   (WINAPI *PFN_SET_NO_CACHE)(void);
typedef BSTR   (WINAPI *PFN_ALLOC_LEN)(const WCHAR *, UINT);
typedef BSTR   (WINAPI *PFN_ALLOC_BYTE_LEN)(const char *, UINT);
typedef INT    (WINAPI *PFN_REALLOC)(BSTR *, const WCHAR *);
typedef INT    (WINAPI *PFN_REALLOC_LEN)(BSTR *, const WCHAR *, UINT);
typedef void   (WINAPI *PFN_FREE)(BSTR);

static void BstrExercise(const SIDE *side, TEXT *text)
{
    static const WCHAR Hello[] = { 'h','e','l','l','o',' ','w','o','r','l','d', 0 };
    BSTR string, other;
    INT ok;
    ULONG index;
    string = ((PFN_ALLOC_LEN)Routine(side, "SysAllocStringLen"))(Hello, 5);
    Add(text, "len5:"); AddScalar(side, text, VT_BSTR, &string);
    Add(text, " nul="); AddHex(text, string ? string[5] : 0xFFFF, 4);
    ok = ((PFN_REALLOC_LEN)Routine(side, "SysReAllocStringLen"))(&string, Hello, 11);
    Add(text, " realloc11:"); AddDecimal(text, (ULONG)ok); AddCharacter(text, ' '); AddScalar(side, text, VT_BSTR, &string);
    ok = ((PFN_REALLOC_LEN)Routine(side, "SysReAllocStringLen"))(&string, string, 3);
    Add(text, " reallocself3:"); AddDecimal(text, (ULONG)ok); AddCharacter(text, ' '); AddScalar(side, text, VT_BSTR, &string);
    ok = ((PFN_REALLOC)Routine(side, "SysReAllocString"))(&string, Hello);
    Add(text, " realloc:"); AddDecimal(text, (ULONG)ok); AddCharacter(text, ' '); AddScalar(side, text, VT_BSTR, &string);
    ok = ((PFN_REALLOC)Routine(side, "SysReAllocString"))(&string, NULL);
    Add(text, " reallocnull:"); AddDecimal(text, (ULONG)ok); Add(text, string == NULL ? " freed" : " kept");
    if (string != NULL) ((PFN_FREE)Routine(side, "SysFreeString"))(string);
    other = ((PFN_ALLOC_BYTE_LEN)Routine(side, "SysAllocStringByteLen"))("abc", 3);
    Add(text, " bytes3:");
    if (other == NULL) Add(text, "null");
    else {
        AddDecimal(text, ((ULONG *)other)[-1]);
        for (index = 0; index < 6; index++) AddHex(text, ((BYTE *)other)[index], 2);
    }
    ((PFN_FREE)Routine(side, "SysFreeString"))(other);
    other = ((PFN_ALLOC_BYTE_LEN)Routine(side, "SysAllocStringByteLen"))(NULL, 4);
    Add(text, " bytes4null:"); AddDecimal(text, other ? ((ULONG *)other)[-1] : 0xFFFF);
    ((PFN_FREE)Routine(side, "SysFreeString"))(other);
    string = SideAllocString(side, NULL);
    Add(text, string == NULL ? " allocnull:null" : " allocnull:string");
    ((PFN_FREE)Routine(side, "SysFreeString"))(NULL);
    string = ((PFN_ALLOC_LEN)Routine(side, "SysAllocStringLen"))(NULL, 4);
    Add(text, " len4null:"); AddDecimal(text, string ? ((ULONG *)string)[-1] : 0xFFFF);
    ((PFN_FREE)Routine(side, "SysFreeString"))(string);
}

static void RunNoCache(void)
{
    static TEXT xp, ex;
    unsigned round;
    /* SetOaNoCache by ordinal, as Firefox-family programs import it. */
    Reset(&xp); Reset(&ex);
    if (g_xp.module != NULL) {
        PFN_SET_NO_CACHE setNoCache = (PFN_SET_NO_CACHE)GetProcAddress(g_xp.module, (LPCSTR)327);
        if (setNoCache != NULL) { setNoCache(); Add(&xp, "called"); } else Add(&xp, "missing");
    }
    {
        PFN_SET_NO_CACHE setNoCache = (PFN_SET_NO_CACHE)GetProcAddress(g_ex.module, (LPCSTR)327);
        if (setNoCache != NULL) { setNoCache(); Add(&ex, "called"); } else Add(&ex, "missing");
    }
    RecordCase("G", "SetOaNoCache(#327)", &xp, &ex);
    for (round = 0; round < 3; round++) {
        Reset(&xp); Reset(&ex);
        if (g_xp.module != NULL) BstrExercise(&g_xp, &xp);
        BstrExercise(&g_ex, &ex);
        RecordCase("G", round == 0 ? "bstr-nocache-1" : round == 1 ? "bstr-nocache-2" : "bstr-nocache-3", &xp, &ex);
    }
}

/*===========================================================================
  Section H -- DispCallFunc with 64-bit integer arguments and results.

  Routines of known signature (below), called through XP's DispCallFunc and
  through the system's with the same argument VARIANTs. Each case records
  the HRESULT, the whole result VARIANT (filled with 0xCC first, so what
  DispCallFunc leaves unwritten shows too) and what the routine received.
  Cases without a 64-bit integer check that the system's DispCallFunc still
  behaves as XP's for everything else.
===========================================================================*/
#define CC_CDECL    1
#define CC_STDCALL  4
typedef HRESULT (WINAPI *PFN_DISP_CALL_FUNC)(void *instance, ULONG_PTR vtableOffset, int callingConvention,
                                              VARTYPE resultType, UINT count, VARTYPE *types,
                                              VARIANTARG **arguments, VARIANT *result);

/* What the routine last called received. */
static ULONGLONG g_receivedFirst, g_receivedSecond, g_receivedThird;

static LONGLONG __stdcall EchoInt64(LONGLONG value)
{
    g_receivedFirst = (ULONGLONG)value;
    return value;
}
static ULONGLONG __stdcall MixArguments(ULONG small, ULONGLONG large, short word, double real)
{
    ULONGLONG realBits;
    ExCopyBytes(&realBits, &real, 8);
    g_receivedFirst = small; g_receivedSecond = large; g_receivedThird = realBits ^ (USHORT)word;
    return large + small;
}
static LONGLONG __cdecl CdeclProduct(LONGLONG left, LONG right)
{
    g_receivedFirst = (ULONGLONG)left; g_receivedSecond = (ULONG)right;
    return left * right;
}
static double __stdcall HalfOfInt64(LONGLONG value)
{
    g_receivedFirst = (ULONGLONG)value;
    return (double)value / 2;
}
static float __stdcall SingleOfInt64(LONGLONG value)
{
    g_receivedFirst = (ULONGLONG)value;
    return (float)value;
}
static LONG __stdcall LowHalf(ULONGLONG value, VARIANT_BOOL flag)
{
    g_receivedFirst = value; g_receivedSecond = (USHORT)flag;
    return (LONG)value;
}
static LONGLONG __stdcall SumWithVariant(VARIANT value, LONGLONG addend)
{
    g_receivedFirst = value.vt; g_receivedSecond = (ULONGLONG)addend;
    return value.u.llVal + addend;
}
static LONGLONG __stdcall NoArguments(void)
{
    g_receivedFirst = 0x5A5A;
    return 0x0123456789ABCDEFLL;
}
static LONG __stdcall ReadThrough(const LONGLONG *value, short word)
{
    g_receivedFirst = (ULONGLONG)*value; g_receivedSecond = (USHORT)word;
    return (LONG)(*value >> 32);
}
static LONG __stdcall SumOfLongs(LONG left, LONG right)
{
    g_receivedFirst = (ULONG)left; g_receivedSecond = (ULONG)right;
    return left + right;
}

/* Plain functions returning a CY (EDX:EAX) and a VARIANT (through the
   hidden result pointer the caller passes first). */
static CY __stdcall MakeCurrency(LONGLONG units)
{
    CY amount;
    g_receivedFirst = (ULONGLONG)units;
    amount.int64 = units * 10000;
    return amount;
}
static VARIANT __stdcall MakeVariant(LONGLONG value, ULONGLONG tag)
{
    VARIANT variant;
    g_receivedFirst = (ULONGLONG)value; g_receivedSecond = tag;
    ExZeroBytes(&variant, sizeof(variant));
    variant.vt = VT_UI8; variant.u.ullVal = tag + (ULONGLONG)value;
    return variant;
}

/* An object whose methods take and return 64-bit integers, called as COM
   methods are: stdcall, the object first. A method returns a CY or a
   VARIANT through a hidden result pointer that follows the object -- the
   C++ member-function convention -- which these C functions spell out. */
typedef struct _CALL_TARGET CALL_TARGET;
typedef struct _CALL_TARGET_VTBL {
    LONGLONG (__stdcall *Negate)(CALL_TARGET *self, LONGLONG value);                       /* slot 0 */
    HRESULT  (__stdcall *Store)(CALL_TARGET *self, ULONGLONG value, CY *last);             /* slot 1 */
    CY      *(__stdcall *AsCurrency)(CALL_TARGET *self, CY *result, LONGLONG units);       /* slot 2: CY */
    VARIANT *(__stdcall *AsVariant)(CALL_TARGET *self, VARIANT *result, LONGLONG value);   /* slot 3: VARIANT */
} CALL_TARGET_VTBL;
struct _CALL_TARGET { const CALL_TARGET_VTBL *vtbl; ULONGLONG stored; };

static LONGLONG __stdcall TargetNegate(CALL_TARGET *self, LONGLONG value)
{
    (void)self; g_receivedFirst = (ULONGLONG)value;
    return -value;
}
static HRESULT __stdcall TargetStore(CALL_TARGET *self, ULONGLONG value, CY *last)
{
    self->stored = value; g_receivedFirst = value;
    if (last != NULL) last->int64 = (LONGLONG)value;
    return S_FALSE;
}
static CY *__stdcall TargetAsCurrency(CALL_TARGET *self, CY *result, LONGLONG units)
{
    (void)self; g_receivedFirst = (ULONGLONG)units;
    result->int64 = units * 10000;
    return result;
}
static VARIANT *__stdcall TargetAsVariant(CALL_TARGET *self, VARIANT *result, LONGLONG value)
{
    (void)self; g_receivedFirst = (ULONGLONG)value;
    ExZeroBytes(result, sizeof(*result));
    result->vt = VT_I8; result->u.llVal = value;
    return result;
}
static const CALL_TARGET_VTBL CallTargetVtbl = { TargetNegate, TargetStore, TargetAsCurrency, TargetAsVariant };

typedef struct _CALL_CASE {
    const char *label;
    BOOL        method;           /* through the target object's vtable */
    ULONG_PTR   routine;          /* a function, or a method's byte offset in the vtable */
    int         convention;
    VARTYPE     resultType;
    UINT        count;
    VARTYPE     types[4];
} CALL_CASE;

static void CallThroughDispCallFunc(const SIDE *side, const CALL_CASE *test, TEXT *text)
{
    static CALL_TARGET target;
    VARIANT values[4], result;
    VARIANTARG *pointers[4];
    CY referencedCurrency;
    static LONGLONG referencedInteger = -0x123456789ALL;
    PFN_DISP_CALL_FUNC dispCallFunc = (PFN_DISP_CALL_FUNC)Routine(side, "DispCallFunc");
    HRESULT hr;
    UINT index;

    if (dispCallFunc == NULL) { Add(text, "missing"); return; }
    /* The same argument values on both sides: each VARIANT holds a distinct
       8-byte pattern (a VT_VARIANT argument holds a VT_I8 VARIANT); a
       VT_BYREF|VT_CY argument points at a CY. */
    for (index = 0; index < 4; index++) {
        ExZeroBytes(&values[index], sizeof(VARIANT));
        values[index].vt = test->types[index];
        values[index].u.ullVal = 0xFEDCBA9876543210ULL - index * 0x1111111111ULL;
        if (test->types[index] == VT_VARIANT) { values[index].vt = VT_I8; values[index].u.llVal = -7; }
        if (test->types[index] == (VT_BYREF | VT_CY)) values[index].u.byref = &referencedCurrency;
        if (test->types[index] == (VT_BYREF | VT_I8)) values[index].u.byref = &referencedInteger;
        if (test->types[index] == VT_R8 || test->types[index] == VT_DATE) values[index].u.dblVal = 2.5;
        pointers[index] = &values[index];
    }
    referencedCurrency.int64 = 0;
    for (index = 0; index < sizeof(result); index++) ((BYTE *)&result)[index] = 0xCC;
    target.vtbl = &CallTargetVtbl; target.stored = 0;
    g_receivedFirst = g_receivedSecond = g_receivedThird = 0;

    hr = dispCallFunc(test->method ? (void *)&target : NULL, test->routine, test->convention, test->resultType,
                      test->count, (VARTYPE *)test->types, pointers, &result);

    AddHResult(text, hr);
    Add(text, " result=");
    for (index = 0; index < 4; index++) {
        if (index != 0) AddCharacter(text, '.');
        AddHex(text, ((const ULONG *)&result)[index], 8);
    }
    Add(text, " received="); AddHex(text, g_receivedFirst, 16); AddCharacter(text, ',');
    AddHex(text, g_receivedSecond, 16); AddCharacter(text, ','); AddHex(text, g_receivedThird, 16);
    if (test->method) {
        Add(text, " stored="); AddHex(text, target.stored, 16);
        Add(text, " currency="); AddHex(text, (ULONGLONG)referencedCurrency.int64, 16);
    }
}

static void RunDispatchCalls(void)
{
    static const CALL_CASE Cases[] = {
        {"EchoInt64(i8)->i8",             FALSE, (ULONG_PTR)EchoInt64,     CC_STDCALL, VT_I8,   1, {VT_I8}},
        {"EchoInt64(ui8)->ui8",           FALSE, (ULONG_PTR)EchoInt64,     CC_STDCALL, VT_UI8,  1, {VT_UI8}},
        {"EchoInt64(i8)->i4",             FALSE, (ULONG_PTR)EchoInt64,     CC_STDCALL, VT_I4,   1, {VT_I8}},
        {"EchoInt64(r8)->i8",             FALSE, (ULONG_PTR)EchoInt64,     CC_STDCALL, VT_I8,   1, {VT_R8}},
        {"EchoInt64(cy)->ui8",            FALSE, (ULONG_PTR)EchoInt64,     CC_STDCALL, VT_UI8,  1, {VT_CY}},
        {"MixArguments(ui4,ui8,i2,r8)",   FALSE, (ULONG_PTR)MixArguments,  CC_STDCALL, VT_UI8,  4, {VT_UI4, VT_UI8, VT_I2, VT_R8}},
        {"MixArguments(bool,i8,bool,date)",FALSE,(ULONG_PTR)MixArguments,  CC_STDCALL, VT_UI8,  4, {VT_BOOL, VT_I8, VT_BOOL, VT_DATE}},
        {"CdeclProduct(i8,i4)",           FALSE, (ULONG_PTR)CdeclProduct,  CC_CDECL,   VT_I8,   2, {VT_I8, VT_I4}},
        {"CdeclProduct-called-stdcall",   FALSE, (ULONG_PTR)CdeclProduct,  CC_STDCALL, VT_I8,   2, {VT_I8, VT_I4}},
        {"EchoInt64-called-cdecl",        FALSE, (ULONG_PTR)EchoInt64,     CC_CDECL,   VT_I8,   1, {VT_I8}},
        {"HalfOfInt64->r8",               FALSE, (ULONG_PTR)HalfOfInt64,   CC_STDCALL, VT_R8,   1, {VT_I8}},
        {"HalfOfInt64->date",             FALSE, (ULONG_PTR)HalfOfInt64,   CC_STDCALL, VT_DATE, 1, {VT_I8}},
        {"SingleOfInt64->r4",             FALSE, (ULONG_PTR)SingleOfInt64, CC_STDCALL, VT_R4,   1, {VT_UI8}},
        {"LowHalf(ui8,bool)->i4",         FALSE, (ULONG_PTR)LowHalf,       CC_STDCALL, VT_I4,   2, {VT_UI8, VT_BOOL}},
        {"LowHalf(ui8,bool)->empty",      FALSE, (ULONG_PTR)LowHalf,       CC_STDCALL, VT_EMPTY,2, {VT_UI8, VT_BOOL}},
        {"SumWithVariant(variant,i8)",    FALSE, (ULONG_PTR)SumWithVariant,CC_STDCALL, VT_I8,   2, {VT_VARIANT, VT_I8}},
        {"NoArguments->i8",               FALSE, (ULONG_PTR)NoArguments,   CC_STDCALL, VT_I8,   0, {0}},
        {"NoArguments->ui8|array",        FALSE, (ULONG_PTR)NoArguments,   CC_STDCALL, VT_UI8 | VT_ARRAY, 0, {0}},
        {"NoArguments(i8)->vt15",         FALSE, (ULONG_PTR)EchoInt64,     CC_STDCALL, 15,      1, {VT_I8}},
        {"null-routine",                  FALSE, 0,                        CC_STDCALL, VT_I8,   1, {VT_I8}},
        {"bad-convention",                FALSE, (ULONG_PTR)EchoInt64,     3,          VT_I8,   1, {VT_I8}},
        {"bad-result-type",               FALSE, (ULONG_PTR)EchoInt64,     CC_STDCALL, VT_I8 | VT_BYREF, 1, {VT_I8}},
        {"bad-argument-type",             FALSE, (ULONG_PTR)EchoInt64,     CC_STDCALL, VT_I8,   2, {VT_I8, 15}},
        {"vector-argument",               FALSE, (ULONG_PTR)EchoInt64,     CC_STDCALL, VT_I8,   2, {VT_I8, VT_VECTOR | VT_I4}},
        {"byref-i8-argument",             FALSE, (ULONG_PTR)ReadThrough,   CC_STDCALL, VT_I4,   2, {VT_BYREF | VT_I8, VT_I2}},
        {"no-int64:SumOfLongs(i4,i4)",    FALSE, (ULONG_PTR)SumOfLongs,    CC_STDCALL, VT_I4,   2, {VT_I4, VT_I4}},
        {"no-int64:SumOfLongs->error",    FALSE, (ULONG_PTR)SumOfLongs,    CC_STDCALL, VT_ERROR,2, {VT_I4, VT_UI4}},
        {"MakeCurrency(i8)->cy",          FALSE, (ULONG_PTR)MakeCurrency,  CC_STDCALL, VT_CY,   1, {VT_I8}},
        {"MakeVariant(i8,ui8)->variant",  FALSE, (ULONG_PTR)MakeVariant,   CC_STDCALL, VT_VARIANT, 2, {VT_I8, VT_UI8}},
        {"Target::Negate(i8)->i8",        TRUE,  0 * sizeof(void *),       CC_STDCALL, VT_I8,   1, {VT_I8}},
        {"Target::Store(ui8,byref-cy)",   TRUE,  1 * sizeof(void *),       CC_STDCALL, VT_ERROR,2, {VT_UI8, VT_BYREF | VT_CY}},
        {"Target::AsCurrency(i8)->cy",    TRUE,  2 * sizeof(void *),       CC_STDCALL, VT_CY,   1, {VT_I8}},
        {"Target::AsVariant(i8)->variant",TRUE,  3 * sizeof(void *),       CC_STDCALL, VT_VARIANT, 1, {VT_I8}},
    };
    unsigned index;
    for (index = 0; index < sizeof(Cases) / sizeof(Cases[0]); index++) {
        static TEXT xp, ex, name;
        Reset(&xp); Reset(&ex); Reset(&name);
        Add(&name, "DispCallFunc:"); Add(&name, Cases[index].label);
        if (g_xp.module != NULL) CallThroughDispCallFunc(&g_xp, &Cases[index], &xp);
        CallThroughDispCallFunc(&g_ex, &Cases[index], &ex);
        RecordCase("H", name.data, &xp, &ex);
    }
}

/*===========================================================================
  Entry point.
===========================================================================*/
static void FolderOfThisProgram(WCHAR *path, DWORD capacity, DWORD *folderLength)
{
    DWORD length = GetModuleFileNameW(NULL, path, capacity), cut = 0, index;
    for (index = 0; index < length; index++) if (path[index] == '\\') cut = index + 1;
    *folderLength = cut;
}

static void AppendName(WCHAR *path, DWORD folderLength, const char *name)
{
    DWORD index = 0;
    while (name[index] != 0) { path[folderLength + index] = (WCHAR)name[index]; index++; }
    path[folderLength + index] = 0;
}

void start(void)
{
    static const WCHAR oleautName[] = { 'o','l','e','a','u','t','3','2','.','d','l','l', 0 };
    WCHAR path[MAX_PATH + 32];
    DWORD folder;
    static TEXT line;
    int failures;

    FolderOfThisProgram(path, MAX_PATH, &folder);
    AppendName(path, folder, "OLEI8RPT.TXT");
    g_report = CreateFileW(path, GENERIC_WRITE, FILE_SHARE_READ, NULL, CREATE_ALWAYS, 0, NULL);
    AppendName(path, folder, "XPOLEAUT.DLL");
    g_xp.module = LoadLibraryW(path);
    g_ex.module = LoadLibraryW(oleautName);
    Summary(g_xp.module != NULL ? "OLEAUTI8: comparing with XPOLEAUT.DLL" : "OLEAUTI8: no XPOLEAUT.DLL, EX results only");
    if (g_ex.module == NULL) { Summary("OLEAUTI8: FAIL oleaut32 not loaded"); ExitProcess(1); }
    SetUpObjects();

    WriteReport("== A routing\r\n");        RunRoutingChecks();       Summary("OLEAUTI8: section A done");
    WriteReport("== B conversions\r\n");    RunDirectConversions();   Summary("OLEAUTI8: section B done");
    WriteReport("== C VariantChangeTypeEx\r\n"); RunChangeTypeMatrix(); Summary("OLEAUTI8: section C done");
    WriteReport("== D Variant routines\r\n"); RunVariantRoutines();    Summary("OLEAUTI8: section D done");
    WriteReport("== E SafeArrays\r\n");     RunSafeArrays();          Summary("OLEAUTI8: section E done");
    WriteReport("== F XP defects\r\n");     RunDefectChecks();        Summary("OLEAUTI8: section F done");
    WriteReport("== G SetOaNoCache\r\n");   RunNoCache();             Summary("OLEAUTI8: section G done");
    WriteReport("== H DispCallFunc\r\n");   RunDispatchCalls();       Summary("OLEAUTI8: section H done");

    Reset(&line);
    Add(&line, "OLEAUTI8: RESULT cases="); AddDecimal(&line, (ULONG)g_cases);
    Add(&line, " same="); AddDecimal(&line, (ULONG)g_same);
    Add(&line, " diff="); AddDecimal(&line, (ULONG)g_differences);
    Add(&line, " checks="); AddDecimal(&line, (ULONG)g_checks);
    Add(&line, " checkfail="); AddDecimal(&line, (ULONG)g_checkFailures);
    Summary(line.data);
    failures = g_differences + g_checkFailures;
    Summary(g_xp.module == NULL ? (g_checkFailures == 0 ? "OLEAUTI8: NOREF" : "OLEAUTI8: FAIL")
                                : (failures == 0 ? "OLEAUTI8: PASS" : "OLEAUTI8: FAIL"));
    if (g_report != INVALID_HANDLE_VALUE) CloseHandle(g_report);
    ExitProcess((UINT)failures);
}
