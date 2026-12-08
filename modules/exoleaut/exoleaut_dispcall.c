/*===========================================================================
  exoleaut_dispcall.c -- DispCallFunc with Windows XP's 64-bit integer
                         arguments and results (VT_I8 / VT_UI8).

  DispCallFunc calls a function (or a method of an object, through its
  vtable) with arguments described by VARIANTs, and stores what it returns
  in a VARIANT. It is how a program or a scripting host calls code it only
  knows from a type description.

  WHAT WINDOWS 2000 LACKS
  -----------------------
  Windows 2000's DispCallFunc (oleaut32 2.40, 0x779d7c00) and Windows XP's
  (5.1.2600.5512, 0x77135c16) are the same routine -- the same checks, the
  same argument and result tables -- except for the two 64-bit integer
  types:
    * an argument of type VT_I8 or VT_UI8: XP pushes its eight bytes, as
      for VT_R8 / VT_CY / VT_DATE; Windows 2000 refuses the call
      (E_INVALIDARG, nothing called);
    * a result of type VT_I8 or VT_UI8: XP stores EDX:EAX in the result's
      llVal; Windows 2000 MAKES the call and then returns E_INVALIDARG,
      the result thrown away.
  XP also marks the thread (TEB SafeThunkCall, +0xFB4) for the duration of
  the call, for Windows XP SP2's emulation of ATL thunks under hardware DEP.
  Windows 2000 has neither DEP nor that emulation -- nothing on it reads the
  mark -- so it is left out.

  HOW IT IS DONE HERE
  -------------------
  The augmented oleaut32 redirects DispCallFunc here (the original stays at
  its ordinal-only alias, 1122). A call that involves no 64-bit integer --
  neither the result type nor any argument type is VT_I8 / VT_UI8 -- goes to
  the genuine Windows 2000 routine unchanged. A call that does is made the
  way XP makes it (below, XP's addresses): the same checks in the same
  order, the arguments laid out on the stack as XP pushes them, the same
  results, the same error codes. test/oleauti8test.c (section H) calls
  routines of every shape through XP's DispCallFunc and this one and
  compares what each routine received and what came back.

  Note: oleaut32's own callers of DispCallFunc (ITypeInfo::Invoke, the
  standard dispatch implementation) call Windows 2000's routine directly,
  not through the export, so they are not affected either way.
===========================================================================*/
#include "exoleaut_private.h"

__declspec(dllimport) HANDLE WINAPI GetProcessHeap(void);
__declspec(dllimport) PVOID  WINAPI HeapAlloc(HANDLE heap, DWORD flags, SIZE_T bytes);
__declspec(dllimport) BOOL   WINAPI HeapFree(HANDLE heap, DWORD flags, PVOID memory);

/* Calling conventions DispCallFunc supports (oaidl.h CALLCONV). */
#define CC_CDECL    1
#define CC_STDCALL  4

/* The highest result type DispCallFunc accepts (VT_ARRAY aside): VT_UINT. */
#define HIGHEST_RESULT_TYPE  0x17
/* The highest argument type its table covers: VT_RECORD. */
#define HIGHEST_ARGUMENT_TYPE 0x24

/*---------------------------------------------------------------------------
  The call itself. A routine cannot be called with an argument list built at
  run time from C, so this small piece is machine code: copy the argument
  image onto the stack, call, and report what the routine left behind.
  The structure is read and written by the assembly below at the offsets
  given; keep them in step.
---------------------------------------------------------------------------*/
typedef struct _EX_DYNAMIC_CALL {
    void        *routine;          /* +0x00 what to call */
    const DWORD *stackImage;       /* +0x04 the arguments as they lie on the
                                             stack, lowest address first */
    ULONG        stackDwords;      /* +0x08 size of that image, in DWORDs */
    ULONG        floatingResult;   /* +0x0C 4: pop st(0) as a float into
                                             floatingValue; 8: as a double;
                                             0: leave the x87 stack alone */
    ULONG        resultLow;        /* +0x10 EAX when the routine returned */
    ULONG        resultHigh;       /* +0x14 EDX when the routine returned */
    ULONG        stackBefore;      /* +0x18 ESP before the arguments */
    ULONG        bytesLeft;        /* +0x1C how far ESP is from stackBefore
                                             afterwards: 0 when the routine
                                             removed its arguments itself */
    BYTE         floatingValue[8]; /* +0x20 */
} EX_DYNAMIC_CALL;

__attribute__((naked, noinline)) static void __stdcall MakeDynamicCall(EX_DYNAMIC_CALL *call)
{
    __asm__ __volatile__(
        "pushl %ebp\n\t"
        "movl  %esp, %ebp\n\t"
        "pushl %ebx\n\t"
        "pushl %esi\n\t"
        "pushl %edi\n\t"
        "movl  8(%ebp), %ebx\n\t"          /* EBX = call; preserved by the routine */
        "movl  %esp, 0x18(%ebx)\n\t"       /* stackBefore */
        "movl  0x08(%ebx), %ecx\n\t"       /* the argument image onto the stack */
        "leal  (,%ecx,4), %eax\n\t"
        "subl  %eax, %esp\n\t"
        "movl  %esp, %edi\n\t"
        "movl  0x04(%ebx), %esi\n\t"
        "cld\n\t"
        "rep movsl\n\t"
        "call  *0x00(%ebx)\n\t"
        "movl  %eax, 0x10(%ebx)\n\t"       /* resultLow */
        "movl  %edx, 0x14(%ebx)\n\t"       /* resultHigh */
        "movl  0x18(%ebx), %eax\n\t"
        "subl  %esp, %eax\n\t"
        "movl  %eax, 0x1C(%ebx)\n\t"       /* bytesLeft */
        "movl  0x0C(%ebx), %eax\n\t"
        "cmpl  $4, %eax\n\t"
        "jne   1f\n\t"
        "fstps 0x20(%ebx)\n\t"
        "jmp   2f\n"
        "1:\n\t"
        "cmpl  $8, %eax\n\t"
        "jne   2f\n\t"
        "fstpl 0x20(%ebx)\n"
        "2:\n\t"
        "leal  -12(%ebp), %esp\n\t"        /* whatever the routine left */
        "popl  %edi\n\t"
        "popl  %esi\n\t"
        "popl  %ebx\n\t"
        "popl  %ebp\n\t"
        "ret   $4\n\t");
}

/*---------------------------------------------------------------------------
  The argument table of XP's DispCallFunc (0x77135d1c): how many DWORDs an
  argument of each type occupies on the stack, or -1 for a type it refuses.
  A VT_BYREF or VT_ARRAY argument is always one DWORD (the pointer).
---------------------------------------------------------------------------*/
static int ArgumentDwords(VARTYPE type)
{
    if ((type & (VT_BYREF | VT_ARRAY)) != 0) return 1;
    switch (type) {
    case VT_EMPTY:                          return 0;   /* nothing pushed */
    case VT_R8: case VT_CY: case VT_DATE:
    case VT_I8: case VT_UI8:                return 2;
    case VT_VARIANT: case VT_DECIMAL:       return 4;   /* the whole VARIANT */
    case VT_NULL: case VT_I2: case VT_I4: case VT_R4: case VT_BSTR: case VT_DISPATCH:
    case VT_ERROR: case VT_BOOL: case VT_UNKNOWN: case VT_I1: case VT_UI1: case VT_UI2:
    case VT_UI4: case VT_INT: case VT_UINT: case VT_RECORD:
                                            return 1;
    default:                                return -1;  /* 15, 0x18..0x23, beyond */
    }
}

/* Append one argument to the image, as XP pushes it: VT_BOOL as its 16-bit
   value zero-extended, a VARIANT or DECIMAL as all 16 bytes of the VARIANT,
   an 8-byte type as the two DWORDs of the value, anything else as the first
   DWORD of the value (for VT_BYREF / VT_ARRAY: the pointer). */
static DWORD *AppendArgument(DWORD *image, VARTYPE type, const VARIANTARG *argument)
{
    const DWORD *words = (const DWORD *)argument;
    int count = ArgumentDwords(type);
    if (count == 4) {
        image[0] = words[0]; image[1] = words[1]; image[2] = words[2]; image[3] = words[3];
    } else if (count == 2) {
        image[0] = words[2]; image[1] = words[3];
    } else if (count == 1) {
        image[0] = (type == VT_BOOL) ? (DWORD)(USHORT)argument->u.boolVal : words[2];
    }
    return image + count;
}

static BOOL IsInt64Type(VARTYPE type) { return type == VT_I8 || type == VT_UI8; }

/* TRUE when Windows 2000's DispCallFunc would refuse (or mishandle) the
   call because of a 64-bit integer: the result type, or an argument type,
   is VT_I8 or VT_UI8 itself (a reference to one, or an array of them, is a
   pointer, which Windows 2000 passes and returns as it should). A missing
   type list is left for the genuine routine to deal with, as before. */
static BOOL CallInvolvesInt64(VARTYPE resultType, UINT argumentCount, const VARTYPE *argumentTypes)
{
    UINT index;
    if (IsInt64Type(resultType)) return TRUE;
    if (argumentTypes == NULL) return FALSE;
    for (index = 0; index < argumentCount; index++)
        if (IsInt64Type(argumentTypes[index])) return TRUE;
    return FALSE;
}

/*===========================================================================
  DispCallFunc (XP 0x77135c16)
===========================================================================*/
HRESULT WINAPI ExOleautDispCallFunc(void *instance, ULONG_PTR vtableOffset, CALLCONV callingConvention,
                                    VARTYPE resultType, UINT argumentCount, VARTYPE *argumentTypes,
                                    VARIANTARG **arguments, VARIANT *result)
{
    DWORD smallImage[64];
    DWORD *image = smallImage, *next;
    ULONG dwords, index;
    USHORT convention = (USHORT)callingConvention;
    BOOL hiddenResultPointer;
    EX_DYNAMIC_CALL call;
    HRESULT hr;

    if (!CallInvolvesInt64(resultType, argumentCount, argumentTypes))
        return EX_CALL_NATIVE(DispCallFunc, (instance, vtableOffset, callingConvention, resultType, argumentCount,
                                             argumentTypes, arguments, result), E_UNEXPECTED);

    /* XP's checks, in XP's order: the result type, the convention, then
       every argument type from the last to the first. */
    if ((resultType & ~VT_ARRAY) > HIGHEST_RESULT_TYPE) return E_INVALIDARG;
    if (convention != CC_CDECL && convention != CC_STDCALL) return E_INVALIDARG;
    dwords = 2;                                     /* the object and a hidden result pointer, at most */
    for (index = argumentCount; index != 0; index--) {
        VARTYPE type = argumentTypes[index - 1];
        int count;
        if ((type & (VT_BYREF | VT_ARRAY)) == 0 && type > HIGHEST_ARGUMENT_TYPE) return E_INVALIDARG;
        count = ArgumentDwords(type);
        if (count < 0) return E_INVALIDARG;
        dwords += (ULONG)count;
    }
    if (dwords > sizeof(smallImage) / sizeof(smallImage[0])) {
        image = (DWORD *)HeapAlloc(GetProcessHeap(), 0, dwords * sizeof(DWORD));
        if (image == NULL) return E_OUTOFMEMORY;
    }

    /* The stack image, lowest address first: the object (when there is
       one), the hidden pointer to the result (a VARIANT or DECIMAL result;
       a CY result of a method), then the arguments from the first on. */
    next = image;
    if (instance != NULL) *next++ = (DWORD)(ULONG_PTR)instance;
    hiddenResultPointer = FALSE;
    if (resultType == VT_VARIANT || resultType == VT_DECIMAL) {
        *next++ = (DWORD)(ULONG_PTR)result;
        hiddenResultPointer = TRUE;
    } else if (resultType == VT_CY && instance != NULL) {
        *next++ = (DWORD)(ULONG_PTR)&result->u.cyVal;
        hiddenResultPointer = TRUE;
    }
    for (index = 0; index < argumentCount; index++)
        next = AppendArgument(next, argumentTypes[index], arguments[index]);

    /* The routine: the vtable slot of a method, or the address itself. */
    call.routine = instance != NULL ? *(void **)(*(BYTE **)instance + vtableOffset) : (void *)vtableOffset;
    if (call.routine == NULL) {
        hr = E_POINTER;
        goto done;
    }
    call.stackImage = image;
    call.stackDwords = (ULONG)(next - image);
    call.floatingResult = 0;
    if (!(resultType & VT_ARRAY)) {
        if (resultType == VT_R4) call.floatingResult = 4;
        else if (resultType == VT_R8 || resultType == VT_DATE) call.floatingResult = 8;
    }
    MakeDynamicCall(&call);

    /* A routine that does not remove its arguments must have been called
       as one that does not (CC_CDECL). */
    if (call.bytesLeft != 0 && convention != CC_CDECL) {
        hr = DISP_E_BADCALLEE;
        goto done;
    }

    /* The result, as XP stores it (0x77135dc8). */
    hr = S_OK;
    if (resultType & VT_ARRAY) {
        result->u.lVal = (LONG)call.resultLow;
        result->vt = resultType;
        goto done;
    }
    switch (resultType) {
    case VT_EMPTY:
    case VT_DECIMAL:            /* written through the hidden pointer */
        result->vt = resultType;
        break;
    case VT_VARIANT:            /* the routine wrote the whole VARIANT */
        break;
    case VT_R4:
        ExCopyBytes(&result->u.fltVal, call.floatingValue, 4);
        result->vt = resultType;
        break;
    case VT_R8:
    case VT_DATE:
        ExCopyBytes(&result->u.dblVal, call.floatingValue, 8);
        result->vt = resultType;
        break;
    case VT_CY:
        if (!hiddenResultPointer) {     /* a plain function returns a CY in EDX:EAX */
            result->u.cyVal.s.Lo = call.resultLow;
            result->u.cyVal.s.Hi = (LONG)call.resultHigh;
        }
        result->vt = resultType;
        break;
    case VT_I8:
    case VT_UI8:
        result->u.ullVal = ((ULONGLONG)call.resultHigh << 32) | call.resultLow;
        result->vt = resultType;
        break;
    case 15:                    /* a type XP accepts up front and refuses only now */
        hr = E_INVALIDARG;
        break;
    default:                    /* the 32-bit types: EAX */
        result->u.lVal = (LONG)call.resultLow;
        result->vt = resultType;
        break;
    }

done:
    if (image != smallImage) HeapFree(GetProcessHeap(), 0, image);
    return hr;
}
