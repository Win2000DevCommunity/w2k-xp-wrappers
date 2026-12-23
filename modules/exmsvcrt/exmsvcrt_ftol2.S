/*===========================================================================
  exmsvcrt_ftol2.S -- Windows Vista's _ftol2, _ftol2_sse and _ftol2_sse_excpt
  (ExMsvcrt.dll).

  Assembled by clang (Intel syntax, C preprocessor).

  A compiler converts a floating-point value to an integer by calling these
  helpers of the C runtime: Visual C++ 2003 and later call _ftol2 (and with
  /arch:SSE2 _ftol2_sse) where Visual C++ 6 called _ftol, which changes the
  x87 control word for every conversion. Windows XP's msvcrt.dll has _ftol
  only; Vista's (7.0.6002) has the new two, which a program built for Vista
  with the system's C runtime -- InkBall, the Direct3D shader compiler --
  imports from msvcrt.dll. These are Vista SP2's, instruction for
  instruction (local labels carry the addresses in Vista's msvcrt.dll).

  _ftol2 (0x7086F249): st(0) truncated toward zero to a 64-bit integer in
  EDX:EAX, st(0) popped. The value is rounded with FISTP in the current
  rounding mode -- the control word is left alone -- and the rounding
  undone when it went away from zero: the difference (value - rounded),
  stored as a float, says which way it went. A value whose rounded form is
  0 or 0x8000000000000000 (the integer indefinite of an out-of-range value)
  is returned as it is.

  _ftol2_sse (0x7086B20B): with SSE2, st(0) popped and truncated by
  CVTTSD2SI to a 32-bit integer in EAX (0x80000000 for a value out of that
  range); without SSE2, _ftol2. Vista's msvcrt records SSE2 at start-up
  (__sse2_available, IsProcessorFeaturePresent(PF_XMMI64_INSTRUCTIONS_
  AVAILABLE)); ExMsvcrt reads the same fact from g_exMsvcrtSse2Available,
  set when it is loaded (exmsvcrt_sse2math.c: the processor reports SSE2
  and an SSE2 instruction runs -- the system has the SSE state enabled).

  _ftol2_sse_excpt (0x7088F08A): _ftol2_sse for code that unmasks x87
  exceptions: the SSE2 conversion only while every x87 exception is masked
  (control word bits 0-6 all set, as in the default 0x027F), since CVTTSD2SI
  raises no x87 exception; otherwise _ftol2, whose FISTP raises the ones
  the program unmasked.
===========================================================================*/

/* The object registers no exception handlers of its own: mark it compatible with
   /SAFESEH (the @feat.00 symbol every compiler-made object carries). */
    .def      @feat.00
    .scl      3
    .type     0
    .endef
    .globl    @feat.00
    .set      @feat.00, 1

    .intel_syntax noprefix
    .text

/*---------------------------------------------------------------------------
  _ftol2: st(0) -> EDX:EAX, truncated; st(0) popped.

  Frame (16-byte aligned): [esp] the difference as a float, [esp + 0x10]
  the rounded value (8 bytes), [esp + 0x18] the value as a float (its sign).
---------------------------------------------------------------------------*/
    .globl _ExMsvcrt_ftol2
_ExMsvcrt_ftol2:
    push      ebp                             /* 7086F249 */
    mov       ebp, esp
    sub       esp, 0x20
    and       esp, 0xFFFFFFF0
    fld       st(0)                           /* the value, twice                  */
    fst       dword ptr [esp + 0x18]          /* as a float: its sign              */
    fistp     qword ptr [esp + 0x10]          /* rounded, current rounding mode    */
    fild      qword ptr [esp + 0x10]          /* the rounded value, back           */
    mov       edx, dword ptr [esp + 0x18]
    mov       eax, dword ptr [esp + 0x10]
    test      eax, eax
    je        .LLowHalfZero                   /* 7086F28E: maybe 0 or indefinite   */
.LCompareWithRounded:                         /* 7086F26C */
    fsubp     st(1), st                       /* value - rounded, the rounded popped */
    test      edx, edx
    js        .LNegativeValue                 /* 70873735 */
    fstp      dword ptr [esp]                 /* the difference as a float         */
    mov       ecx, dword ptr [esp]
    add       ecx, 0x7FFFFFFF                 /* carry: the difference is below 0  */
    sbb       eax, 0                          /*   rounded up: one less            */
    mov       edx, dword ptr [esp + 0x14]
    sbb       edx, 0
.LReturn:                                     /* 7086F28C */
    leave
    ret
.LNegativeValue:                              /* 70873735 */
    fstp      dword ptr [esp]
    mov       ecx, dword ptr [esp]
    xor       ecx, 0x80000000                 /* the difference negated            */
    add       ecx, 0x7FFFFFFF                 /* carry: the difference is above 0  */
    adc       eax, 0                          /*   rounded down: one more          */
    mov       edx, dword ptr [esp + 0x14]
    adc       edx, 0
    jmp       .LReturn
.LLowHalfZero:                                /* 7086F28E */
    mov       edx, dword ptr [esp + 0x14]
    test      edx, 0x7FFFFFFF
    jne       .LCompareWithRounded            /* a value with low half 0           */
    fstp      dword ptr [esp + 0x18]          /* 0 or indefinite: both popped      */
    fstp      dword ptr [esp + 0x18]
    jmp       .LReturn

/*---------------------------------------------------------------------------
  _ftol2_sse: st(0) -> EAX (CVTTSD2SI) with SSE2, else _ftol2.
---------------------------------------------------------------------------*/
    .globl _ExMsvcrt_ftol2_sse
_ExMsvcrt_ftol2_sse:
    cmp       dword ptr [_g_exMsvcrtSse2Available], 0     /* 7086B20B */
    je        _ExMsvcrt_ftol2
.LConvertWithSse2:                            /* 7086B218 */
    push      ebp
    mov       ebp, esp
    sub       esp, 8
    and       esp, 0xFFFFFFF8
    fstp      qword ptr [esp]
    cvttsd2si eax, qword ptr [esp]
    leave
    ret

/*---------------------------------------------------------------------------
  _ftol2_sse_excpt: _ftol2_sse when SSE2 is there and every x87 exception
  is masked, else _ftol2.
---------------------------------------------------------------------------*/
#define X87_ALL_EXCEPTIONS_MASKED 0x7F        /* control word bits 0-6 */

    .globl _ExMsvcrt_ftol2_sse_excpt
_ExMsvcrt_ftol2_sse_excpt:
    cmp       dword ptr [_g_exMsvcrtSse2Available], 0     /* 7088F08A */
    je        _ExMsvcrt_ftol2
    sub       esp, 4
    fnstcw    word ptr [esp]                  /* the x87 control word              */
    pop       eax
    and       ax, X87_ALL_EXCEPTIONS_MASKED
    cmp       ax, X87_ALL_EXCEPTIONS_MASKED
    je        .LConvertWithSse2               /* nothing to raise: CVTTSD2SI       */
    jmp       _ExMsvcrt_ftol2                 /* an exception unmasked: FISTP      */
