/*===========================================================================
  exmsvcrt_sse2math.S -- Windows XP's SSE2 math routines and the dispatchers
  of the thirteen msvcrt exports they serve (ExMsvcrt.dll).

  Assembled by clang (Intel syntax, C preprocessor). The C half --
  _set_SSE2_enable, the SSE2 detection, __libm_error_support and the
  lookup of Windows 2000's own routines -- and the design are described in
  exmsvcrt_sse2math.c.

  THE DISPATCHERS

  ceil, floor, modf, atan, _CIatan, exp, _CIexp, log, _CIlog, log10,
  _CIlog10, pow and _CIpow are Windows XP's dispatchers (_ceil 77C502B0,
  _CIatan 77C4CC40, ... all thirteen alike): Windows XP's SSE2 routine when
  _set_SSE2_enable turned the routines on and the SSE control register and
  the x87 control word both mask every exception, otherwise the routine
  Windows 2000's msvcrt.dll always ran -- its own code, kept at an alias
  ordinal of the augmented msvcrt.dll and found when ExMsvcrt is loaded
  (g_exMsvcrtOriginalMathRoutine). EAX and the flags are their scratch, as
  in XP's; the x87 stack, the other registers and the stack arrive at the
  chosen routine exactly as the caller left them.

  THE SSE2 ROUTINES

  Windows XP SP3's msvcrt.dll (7.0.2600.5512) __ceil_pentium4,
  __floor_pentium4, __modf_pentium4, __atan_pentium4, __exp_pentium4,
  __log_pentium4, __log10_pentium4 and __pow_pentium4, with the _CI entry
  points that take their arguments from the x87 stack, written out
  instruction for instruction so that every result, NaN payload, status
  flag and special case is Windows XP's (held to XP's msvcrt answer for
  answer in the CPU emulator: test/host/exmsvcrt_sse2math_hosttest.py).
  Each local label carries the address of the instruction in XP's
  msvcrt.dll, so a reader can follow the code side by side with XP's.

  Calling conventions, as in XP:
    ExMsvcrtSse2Ceil / Floor / Atan / Exp / Log / Log10: cdecl, the double
      argument on the stack, the result in st(0);
    ExMsvcrtSse2Modf: cdecl (double value, double *integerPart), the
      fraction in st(0);
    ExMsvcrtSse2Pow: cdecl (double base, double exponent), the result in
      st(0);
    ExMsvcrtSse2CIatan / CIexp / CIlog / CIlog10: the argument in st(0)
      (popped), the result in st(0);
    ExMsvcrtSse2CIpow: the base in st(1), the exponent in st(0) (both
      popped), the result in st(0).
  Special cases go to ExMsvcrtLibmErrorSupport(argument1, argument2,
  result, code) -- Windows XP's __libm_error_support (exmsvcrt_sse2math.c).

  The routines use the SSE registers freely (they are volatile across
  calls) and leave the stack 16-byte aligned for their packed constants by
  reading them only through absolute, aligned addresses.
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
  The dispatcher every redirected export runs first: Windows XP's, with
  Windows 2000's own routine in the place of XP's x87 one.

    exportSymbol   the name ExMsvcrt.dll exports (exmsvcrt.def)
    sse2Routine    Windows XP's SSE2 routine (below)
    originalSlot   the redirect's index: g_exMsvcrtOriginalMathRoutine[slot]
                   holds Windows 2000's routine (EX_MSVCRT_REDIRECT)
---------------------------------------------------------------------------*/
.macro EX_MSVCRT_MATH_DISPATCHER exportSymbol, sse2Routine, originalSlot
    .globl \exportSymbol
\exportSymbol:
    cmp       dword ptr [_g_exMsvcrtUseSse2MathRoutines], 0
    je        .LUseOriginal\@                 /* SSE2 routines not turned on      */
    sub       esp, 8
    stmxcsr   dword ptr [esp + 4]
    mov       eax, dword ptr [esp + 4]
    and       eax, 0x1f80                     /* MXCSR exception masks            */
    cmp       eax, 0x1f80
    jne       .LMasksChecked\@                /* one unmasked: the x87 routine    */
    fnstcw    word ptr [esp]
    mov       ax, word ptr [esp]
    and       ax, 0x7f                        /* x87 exception masks (and bit 6)  */
    cmp       ax, 0x7f
.LMasksChecked\@:
    lea       esp, [esp + 8]                  /* the flags survive LEA            */
    jne       .LUseOriginal\@
    jmp       \sse2Routine
.LUseOriginal\@:
    jmp       dword ptr [_g_exMsvcrtOriginalMathRoutine + 4 * \originalSlot]
.endm

    EX_MSVCRT_MATH_DISPATCHER _ExMsvcrt_ceil,    _ExMsvcrtSse2Ceil,     0
    EX_MSVCRT_MATH_DISPATCHER _ExMsvcrt_floor,   _ExMsvcrtSse2Floor,    1
    EX_MSVCRT_MATH_DISPATCHER _ExMsvcrt_modf,    _ExMsvcrtSse2Modf,     2
    EX_MSVCRT_MATH_DISPATCHER _ExMsvcrt_atan,    _ExMsvcrtSse2Atan,     3
    EX_MSVCRT_MATH_DISPATCHER _ExMsvcrt_CIatan,  _ExMsvcrtSse2CIatan,   4
    EX_MSVCRT_MATH_DISPATCHER _ExMsvcrt_exp,     _ExMsvcrtSse2Exp,      5
    EX_MSVCRT_MATH_DISPATCHER _ExMsvcrt_CIexp,   _ExMsvcrtSse2CIexp,    6
    EX_MSVCRT_MATH_DISPATCHER _ExMsvcrt_log,     _ExMsvcrtSse2Log,      7
    EX_MSVCRT_MATH_DISPATCHER _ExMsvcrt_CIlog,   _ExMsvcrtSse2CIlog,    8
    EX_MSVCRT_MATH_DISPATCHER _ExMsvcrt_log10,   _ExMsvcrtSse2Log10,    9
    EX_MSVCRT_MATH_DISPATCHER _ExMsvcrt_CIlog10, _ExMsvcrtSse2CIlog10, 10
    EX_MSVCRT_MATH_DISPATCHER _ExMsvcrt_pow,     _ExMsvcrtSse2Pow,     11
    EX_MSVCRT_MATH_DISPATCHER _ExMsvcrt_CIpow,   _ExMsvcrtSse2CIpow,   12

/*===========================================================================
  ceil -- Windows XP's __ceil_pentium4 (msvcrt 77C502F0).

  ExMsvcrtSse2Ceil(double x): cdecl, the result in st(0).

  The fraction bits of x are cleared by shifting the 64-bit pattern right
  and back left by 1075 - (biased exponent): every bit below the binary point
  falls out (a shift of 64 or more clears everything). For a negative x that
  truncation toward zero is ceil(x); for a positive x one is added when bits
  were cut off. -1 < x < 0 gives -0, 0 <= x < 1 gives 1 for x > 0 and +0
  otherwise. |x| >= 2^52 (already an integer), the infinities and the NaNs
  come back as they are; a NaN is reported to __libm_error_support (code
  1004, _DOMAIN "ceil"), which leaves the result in x's own stack slot.
===========================================================================*/

    /* x; EAX = its sign and biased exponent; XMM2 = 1075 - exponent: the shift that */
    /* drops every fraction bit (64 or more drops everything) */
    .globl _ExMsvcrtSse2Ceil
_ExMsvcrtSse2Ceil:
    movq      xmm0, qword ptr [esp + 4]
    movapd    xmm2, xmmword ptr [ExSse2CeilFractionShiftBias]
    movapd    xmm1, xmm0
    movapd    xmm7, xmm0
    psrlq     xmm0, 0x34
    movd      eax, xmm0
    andpd     xmm0, xmmword ptr [ExSse2CeilExponentMask]
    psubd     xmm2, xmm0
    psrlq     xmm1, xmm2

    /* negative x: ceil(x) is x truncated toward zero */
    test      eax, 0x800
    je        .LCeil_77C50372
    cmp       eax, 0xbff
    jl        .LCeil_77C503AA
    psllq     xmm1, xmm2
    cmp       eax, 0xc32
    jg        .LCeil_77C50343
    movq      qword ptr [esp + 4], xmm1
    fld       qword ptr [esp + 4]
    ret

    /* |x| >= 2^52, an infinity or a NaN: x itself; a NaN is reported first */
    /* (code 1004) and the answer is what is left in x's stack slot */
.LCeil_77C50343:
    ucomisd   xmm7, xmm7
    jnp       .LCeil_77C5036D
    mov       edx, 0x3ec
    sub       esp, 0x10
    mov       dword ptr [esp + 0xc], edx
    mov       edx, esp
    add       edx, 0x14
    mov       dword ptr [esp + 8], edx
    mov       dword ptr [esp + 4], edx
    mov       dword ptr [esp], edx
    call      _ExMsvcrtLibmErrorSupport
    add       esp, 0x10
.LCeil_77C5036D:
    fld       qword ptr [esp + 4]
    ret

    /* positive x: truncate, then add 1 when a fraction was cut off (x > the */
    /* truncated value) */
.LCeil_77C50372:
    movq      xmm0, qword ptr [esp + 4]
    psllq     xmm1, xmm2
    movapd    xmm3, xmm0
    cmpnlepd  xmm0, xmm1
    cmp       eax, 0x3ff
    jl        .LCeil_77C503B1
    cmp       eax, 0x432
    jg        .LCeil_77C50343
    andpd     xmm0, xmmword ptr [ExSse2CeilOnePair]
    addsd     xmm1, xmm0
    movq      qword ptr [esp + 4], xmm1
    fld       qword ptr [esp + 4]
    ret

    /* -1 < x <= -0: -0 */
.LCeil_77C503AA:
    fld       qword ptr [ExSse2CeilNegativeZero]
    ret

    /* 0 <= x < 1: 1 when x > 0, else +0 */
.LCeil_77C503B1:
    cmpnlepd  xmm3, xmmword ptr [ExSse2CeilZeroPair]
    andpd     xmm3, xmmword ptr [ExSse2CeilOnePair]
    movq      qword ptr [esp + 4], xmm3
    fld       qword ptr [esp + 4]
    ret

/*===========================================================================
  floor -- Windows XP's __floor_pentium4 (msvcrt 77C504D0).

  ExMsvcrtSse2Floor(double x): cdecl, the result in st(0).

  ceil's method mirrored: the truncation toward zero is floor(x) for a
  positive x; for a negative x one is subtracted when bits were cut off.
  0 <= x < 1 gives +0, -1 < x < 0 gives -1 (-0 stays -0). |x| >= 2^52, the
  infinities and the NaNs come back as they are; a NaN is reported (code
  1005, _DOMAIN "floor").
===========================================================================*/

    /* x; EAX = its sign and biased exponent; XMM2 = 1075 - exponent */
    .globl _ExMsvcrtSse2Floor
_ExMsvcrtSse2Floor:
    movq      xmm0, qword ptr [esp + 4]
    movapd    xmm2, xmmword ptr [ExSse2FloorFractionShiftBias]
    movapd    xmm1, xmm0
    movapd    xmm7, xmm0
    psrlq     xmm0, 0x34
    movd      eax, xmm0
    andpd     xmm0, xmmword ptr [ExSse2FloorExponentMask]
    psubd     xmm2, xmm0
    psrlq     xmm1, xmm2
    test      eax, 0x800
    jne       .LFloor_77C50552

    /* positive x: floor(x) is x truncated */
    cmp       eax, 0x3ff
    jl        .LFloor_77C5058A
    psllq     xmm1, xmm2
    cmp       eax, 0x432
    jg        .LFloor_77C50523
    movq      qword ptr [esp + 4], xmm1
    fld       qword ptr [esp + 4]
    ret

    /* |x| >= 2^52, an infinity or a NaN: x itself; a NaN is reported first */
    /* (code 1005) */
.LFloor_77C50523:
    ucomisd   xmm7, xmm7
    jnp       .LFloor_77C5054D
    mov       edx, 0x3ed
    sub       esp, 0x10
    mov       dword ptr [esp + 0xc], edx
    mov       edx, esp
    add       edx, 0x14
    mov       dword ptr [esp + 8], edx
    mov       dword ptr [esp + 4], edx
    mov       dword ptr [esp], edx
    call      _ExMsvcrtLibmErrorSupport
    add       esp, 0x10
.LFloor_77C5054D:
    fld       qword ptr [esp + 4]
    ret

    /* negative x: truncate, then subtract 1 when a fraction was cut off */
.LFloor_77C50552:
    movq      xmm0, qword ptr [esp + 4]
    psllq     xmm1, xmm2
    movapd    xmm3, xmm0
    cmpltpd   xmm0, xmm1
    cmp       eax, 0xbff
    jl        .LFloor_77C5058D
    cmp       eax, 0xc32
    jg        .LFloor_77C50523
    andpd     xmm0, xmmword ptr [ExSse2FloorOnePair]
    subsd     xmm1, xmm0
    movq      qword ptr [esp + 4], xmm1
    fld       qword ptr [esp + 4]
    ret

    /* 0 <= x < 1: +0 */
.LFloor_77C5058A:
    fldz
    ret

    /* -1 < x <= -0: -1 for x < 0, -0 for -0 */
.LFloor_77C5058D:
    cmpltpd   xmm3, xmmword ptr [ExSse2FloorNegativeZeroPair]
    orpd      xmm3, xmmword ptr [ExSse2FloorNegativeZeroPair]
    andpd     xmm3, xmmword ptr [ExSse2FloorMinusOne]
    movq      qword ptr [esp + 4], xmm3
    fld       qword ptr [esp + 4]
    ret

/*===========================================================================
  modf -- Windows XP's __modf_pentium4 (msvcrt 77C508A0).

  ExMsvcrtSse2Modf(double x, double *integerPart): cdecl, the fraction in
  st(0).

  The integer part is x with its fraction bits cleared (the shift of ceil);
  the fraction is x minus it, carrying x's sign (so -3.0 gives -0). |x| < 1:
  the integer part is a zero of x's sign and the fraction x itself.
  |x| >= 2^52: the integer part is x, the fraction a zero of x's sign. An
  infinity gives itself and a signed zero; a NaN gives x + x (quiet) for the
  integer part and is reported (code 1007, _DOMAIN "modf") -- the second
  argument XP passes then is whatever lies beyond x on the caller's stack.
===========================================================================*/

    /* x; EAX = its biased exponent, EDX = sign and exponent, XMM4 = a zero of x's */
    /* sign, XMM1 = x with its fraction bits cleared (the integer part), ECX = where */
    /* the integer part goes */
    .globl _ExMsvcrtSse2Modf
_ExMsvcrtSse2Modf:
    movq      xmm0, qword ptr [esp + 4]
    movapd    xmm2, xmmword ptr [ExSse2ModfFractionShiftBias]
    movapd    xmm3, xmm0
    movapd    xmm1, xmm0
    movapd    xmm4, xmm0
    movapd    xmm6, xmm0
    psllq     xmm0, 1
    psrlq     xmm0, 0x35
    psrlq     xmm3, 0x34
    andpd     xmm4, xmmword ptr [ExSse2ModfSignMask]
    movd      eax, xmm0
    psubd     xmm2, xmm0
    mov       ecx, dword ptr [esp + 0xc]
    psrlq     xmm1, xmm2
    psllq     xmm1, xmm2
    movd      edx, xmm3
    cmp       eax, 0x3ff
    jl        .LModf_77C50912
    cmp       eax, 0x432
    jg        .LModf_77C5091B

    /* 1 <= |x| < 2^52: the integer part, and the fraction x - integer part with */
    /* x's sign */
    movq      qword ptr [ecx], xmm1
    subsd     xmm6, xmm1
    orpd      xmm6, xmm4
    movq      qword ptr [esp + 4], xmm6
    fld       qword ptr [esp + 4]
    ret

    /* |x| < 1: a signed zero for the integer part, x for the fraction */
.LModf_77C50912:
    movq      qword ptr [ecx], xmm4
    fld       qword ptr [esp + 4]
    ret

    /* |x| >= 2^52 or not finite: the integer part is x; an integer gives a zero */
    /* of its sign */
.LModf_77C5091B:
    cmp       eax, 0x7ff
    movq      xmm0, qword ptr [esp + 4]
    je        .LModf_77C50939
    movq      qword ptr [ecx], xmm0
    cmp       edx, 0x800
    fldz
    jl        .LModf_77C50938
    fchs
.LModf_77C50938:
    ret

    /* an infinity or a NaN: the integer part x + x (a NaN made quiet); the */
    /* fraction a signed zero for an infinity, the NaN itself (reported, code 1007) */
    /* for a NaN */
.LModf_77C50939:
    movapd    xmm1, xmm0
    addsd     xmm0, xmm0
    movq      qword ptr [ecx], xmm0
    andpd     xmm0, xmmword ptr [ExSse2ModfMantissaMask]
    cmpneqpd  xmm0, xmmword ptr [ExSse2ModfZeroPair]
    pextrw    eax, xmm0, 0
    andpd     xmm0, xmm1
    orpd      xmm0, xmm4
    mov       edx, 0x3ef
    cmp       eax, 0
    jne       .LModf_77C50978
    movq      qword ptr [esp + 4], xmm0
    fld       qword ptr [esp + 4]
    ret
.LModf_77C50978:
    sub       esp, 0x1c
    movlpd    qword ptr [esp + 0x10], xmm0
    mov       dword ptr [esp + 0xc], edx
    mov       edx, esp
    add       edx, 0x10
    mov       dword ptr [esp + 8], edx
    add       edx, 0x18
    mov       dword ptr [esp + 4], edx
    sub       edx, 8
    mov       dword ptr [esp], edx
    call      _ExMsvcrtLibmErrorSupport
    fld       qword ptr [esp + 0x10]
    add       esp, 0x1c
    ret

/*===========================================================================
  atan -- Windows XP's __CIatan_pentium4 (msvcrt 77C50D80) and
  __atan_pentium4 (77C50D98).

  ExMsvcrtSse2Atan(double x): cdecl, the result in st(0).
  ExMsvcrtSse2CIatan: x in st(0) (popped), the result in st(0).

  By |x|:
    |x| < 2^-27         x itself, plus the square of a tiny constant on the
                        x87 unit so that the inexact (and, for a subnormal x,
                        the underflow) exception is raised as XP raises it;
    |x| < 1/32          x - x*x^2*P(x^4), P a short polynomial evaluated two
                        coefficients at a time (even and odd halves packed);
    |x| < 0.375         the same with a longer polynomial;
    |x| < 8             table reduction: c = |x| truncated to a multiple of
                        1/32, t = (|x| - c) / (1 + |x|*c), and
                        atan(|x|) = atan(c) (table: high part, low part) + t -
                        t*t^2*P(t^4), x's sign put back;
    |x| < 1.633e16      atan(|x|) = pi/2 - atan(1/|x|), the same polynomial
                        on t = -1/|x| (table entry 256 holds pi/2);
    larger, infinite    +/-pi/2 (plus a tiny constant: inexact);
    NaN                 reported (code 1003, _DOMAIN "atan").
===========================================================================*/

    /* the x87-stack entry: pop x into a 16-byte aligned slot and run the body */
    .globl _ExMsvcrtSse2CIatan
_ExMsvcrtSse2CIatan:
    push      ebp
    mov       ebp, esp
    sub       esp, 8
    and       esp, 0xfffffff0
    fstp      qword ptr [esp]
    movq      xmm7, qword ptr [esp]
    call      .LAtan_77C50D9E
    leave
    ret

    /* x in both halves of XMM7, |x| in XMM2; by |x|: */
    .globl _ExMsvcrtSse2Atan
_ExMsvcrtSse2Atan:
    movq      xmm7, qword ptr [esp + 4]
.LAtan_77C50D9E:
    unpcklpd  xmm7, xmm7
    movapd    xmm2, xmm7
    andpd     xmm2, xmmword ptr [ExSse2AtanAbsoluteMask]
    comisd    xmm2, qword ptr [ExSse2AtanHugeLimit]
    jp        .LAtan_77C51042
    jae       .LAtan_77C51017
    comisd    xmm2, qword ptr [ExSse2AtanShortPolynomialLimit]
    jae       .LAtan_77C50E3A
    comisd    xmm2, qword ptr [ExSse2AtanTinyLimit]
    jb        .LAtan_77C50FD0

    /* 2^-27 <= |x| < 1/32: x - x*x^2*P(x^4), the short polynomial in two packed */
    /* halves */
    movapd    xmm1, xmm2
    mulpd     xmm1, xmm2
    movapd    xmm3, xmm1
    mulpd     xmm3, xmm1
    movapd    xmm5, xmmword ptr [ExSse2AtanData + 240]
    mulpd     xmm5, xmm3
    addpd     xmm5, xmmword ptr [ExSse2AtanData + 224]
    mulpd     xmm5, xmm3
    addpd     xmm5, xmmword ptr [ExSse2AtanData + 208]
    mulpd     xmm5, xmm3
    addpd     xmm5, xmmword ptr [ExSse2AtanShortPolynomial]
    mulsd     xmm5, xmm1
    movapd    xmm3, xmm5
    shufpd    xmm3, xmm3, 1
    addsd     xmm5, xmm3
    mulsd     xmm5, xmm7
    subsd     xmm7, xmm5
    movq      qword ptr [esp + 4], xmm7
    fld       qword ptr [esp + 4]
    ret

    /* 1/32 <= |x| < 0.375: the same with the long polynomial */
.LAtan_77C50E3A:
    comisd    xmm2, qword ptr [ExSse2AtanLongPolynomialLimit]
    jae       .LAtan_77C50ED8
    movapd    xmm1, xmm2
    mulpd     xmm1, xmm2
    movapd    xmm3, xmm1
    mulpd     xmm3, xmm1
    movapd    xmm5, xmmword ptr [ExSse2AtanData + 176]
    mulpd     xmm5, xmm3
    addpd     xmm5, xmmword ptr [ExSse2AtanData + 160]
    mulpd     xmm5, xmm3
    addpd     xmm5, xmmword ptr [ExSse2AtanData + 144]
    mulpd     xmm5, xmm3
    addpd     xmm5, xmmword ptr [ExSse2AtanData + 128]
    mulpd     xmm5, xmm3
    addpd     xmm5, xmmword ptr [ExSse2AtanData + 112]
    mulpd     xmm5, xmm3
    addpd     xmm5, xmmword ptr [ExSse2AtanData + 96]
    mulpd     xmm5, xmm3
    addpd     xmm5, xmmword ptr [ExSse2AtanData + 80]
    mulpd     xmm5, xmm3
    addpd     xmm5, xmmword ptr [ExSse2AtanLongPolynomial]
    mulsd     xmm5, xmm1
    movapd    xmm3, xmm5
    shufpd    xmm3, xmm3, 1
    addsd     xmm5, xmm3
    mulsd     xmm5, xmm7
    subsd     xmm7, xmm5
    movq      qword ptr [esp + 4], xmm7
    fld       qword ptr [esp + 4]
    ret

    /* 0.375 <= |x|: XMM6 = x's sign; |x| < 8 uses the table, beyond it 1/|x| */
.LAtan_77C50ED8:
    movq      xmm6, xmm7
    xorpd     xmm6, xmm2
    comisd    xmm2, qword ptr [ExSse2AtanTableLimit]
    jae       .LAtan_77C50F39

    /* the table entry of c = |x| truncated to a multiple of 1/32 (each entry: */
    /* atan(c) high, atan(c) low, c); t = (|x| - c) / (1 + |x|*c) */
    movq      xmm0, qword ptr [ExSse2AtanIndexOffset]
    movq      xmm5, qword ptr [ExSse2AtanIndexBias]
    movq      xmm3, xmm2
    addsd     xmm3, xmm0
    psrlq     xmm3, 0x2c
    psubd     xmm3, xmm5
    movd      eax, xmm3
    lea       eax, [eax + eax*2]
    movq      xmm5, qword ptr [eax*8 + ExSse2AtanTable + 16]
    movq      xmm3, xmm2
    subsd     xmm2, xmm5
    mulsd     xmm3, xmm5
    addsd     xmm3, qword ptr [ExSse2AtanOnePair]
    divsd     xmm2, xmm3
    unpcklpd  xmm2, xmm2
    jmp       .LAtan_77C50F52

    /* 8 <= |x|: entry 256 (pi/2 high and low) and t = -1/|x| */
.LAtan_77C50F39:
    mov       eax, 0x300
    movq      xmm0, xmm2
    movq      xmm2, qword ptr [ExSse2AtanMinusOnePair]
    divsd     xmm2, xmm0
    unpcklpd  xmm2, xmm2

    /* atan(c) + t - t*t^2*P(t^4) (the short polynomial), with x's sign */
.LAtan_77C50F52:
    movq      xmm0, qword ptr [eax*8 + ExSse2AtanTableEntries]
    movq      xmm4, qword ptr [eax*8 + ExSse2AtanTable + 8]
    movapd    xmm1, xmm2
    mulpd     xmm1, xmm2
    movapd    xmm3, xmm1
    mulpd     xmm3, xmm1
    movapd    xmm5, xmmword ptr [ExSse2AtanData + 240]
    mulpd     xmm5, xmm3
    addpd     xmm5, xmmword ptr [ExSse2AtanData + 224]
    mulpd     xmm5, xmm3
    addpd     xmm5, xmmword ptr [ExSse2AtanData + 208]
    mulpd     xmm5, xmm3
    addpd     xmm5, xmmword ptr [ExSse2AtanShortPolynomial]
    mulsd     xmm5, xmm1
    movapd    xmm3, xmm5
    shufpd    xmm3, xmm3, 1
    addsd     xmm5, xmm3
    mulsd     xmm5, xmm2
    subsd     xmm5, xmm4
    subsd     xmm5, xmm2
    subsd     xmm0, xmm5
    orpd      xmm0, xmm6
    movq      qword ptr [esp + 4], xmm0
    fld       qword ptr [esp + 4]
    ret

    /* |x| < 2^-27: x itself for a zero; otherwise x plus the square of a tiny */
    /* constant on the x87 unit (rounded to a double first for a subnormal x), which */
    /* raises inexact -- and underflow -- as XP's code does */
.LAtan_77C50FD0:
    comisd    xmm2, qword ptr [ExSse2AtanZeroPair]
    jne       .LAtan_77C50FDF
    fld       qword ptr [esp + 4]
    ret
.LAtan_77C50FDF:
    comisd    xmm2, qword ptr [ExSse2AtanSmallestNormal]
    jae       .LAtan_77C51006
    fld       qword ptr [ExSse2AtanTinyForInexact]
    fmul      qword ptr [ExSse2AtanTinyForInexact]
    sub       esp, 8
    fstp      qword ptr [esp]
    fld       qword ptr [esp]
    add       esp, 8
    fadd      qword ptr [esp + 4]
    ret
.LAtan_77C51006:
    fld       qword ptr [ExSse2AtanTinyForInexact]
    fmul      qword ptr [ExSse2AtanTinyForInexact]
    fadd      qword ptr [esp + 4]
    ret

    /* |x| >= 1.633e16 or infinite: +-pi/2 (plus the tiny constant's square: inexact) */
.LAtan_77C51017:
    movq      xmm0, xmm2
    movq      xmm3, qword ptr [ExSse2AtanInfinityPair]
    andpd     xmm0, xmm3
    ucomisd   xmm0, xmm3
    jp        .LAtan_77C51042
    mov       eax, dword ptr [esp + 8]
    shr       eax, 0x1f
    fld       qword ptr [ExSse2AtanTinyForInexact]
    fadd      qword ptr [eax*8 + ExSse2AtanHalfPiBySign]
    ret

    /* a NaN: reported (code 1003); the answer is what is left in x's slot */
.LAtan_77C51042:
    mov       edx, 0x3eb
    sub       esp, 0x10
    mov       dword ptr [esp + 0xc], edx
    mov       edx, esp
    add       edx, 0x14
    mov       dword ptr [esp + 8], edx
    mov       dword ptr [esp + 4], edx
    mov       dword ptr [esp], edx
    call      _ExMsvcrtLibmErrorSupport
    add       esp, 0x10
    fld       qword ptr [esp + 4]
    ret

/*===========================================================================
  exp -- Windows XP's __CIexp_pentium4 (msvcrt 77C514D0) and __exp_pentium4
  (77C514E8).

  ExMsvcrtSse2Exp(double x): cdecl, the result in st(0).
  ExMsvcrtSse2CIexp: x in st(0) (popped), the result in st(0).

  k = round(x * 64/ln2) (by adding and subtracting 1.5 * 2^52), r = x -
  k*ln2/64 with ln2/64 split into a high and a low part, j = k mod 64,
  m = k div 64; exp(x) = 2^m * 2^(j/64) * (1 + p(r)), 2^(j/64) from a
  64-entry table (the low correction and the mantissa bits; the exponent
  bits of 2^m are ORed in), p(r) = r + r^2/2 + ... evaluated in two packed
  halves. When 2^m would leave the normal range the scaling is done on the
  x87 unit at 64-bit precision, in two steps, so that a result near
  overflow or underflow is rounded once.
    |x| < 2^-54         1 + x;
    result overflows    reported (code 14, _OVERFLOW "exp": ERANGE);
    result underflows   reported (code 15, _UNDERFLOW "exp");
    x = +inf / -inf     +inf / +0;
    NaN                 reported (code 1002, _DOMAIN "exp").
===========================================================================*/

    /* the x87-stack entry: pop x into a 16-byte aligned slot and run the body */
    .globl _ExMsvcrtSse2CIexp
_ExMsvcrtSse2CIexp:
    push      ebp
    mov       ebp, esp
    sub       esp, 8
    and       esp, 0xfffffff0
    fstp      qword ptr [esp]
    movq      xmm0, qword ptr [esp]
    call      .LExp_77C514EE
    leave
    ret

    /* x in both halves of XMM0; 2^-54 <= |x| < 1024 takes the main road */
    .globl _ExMsvcrtSse2Exp
_ExMsvcrtSse2Exp:
    movlpd    xmm0, qword ptr [esp + 4]
.LExp_77C514EE:
    unpcklpd  xmm0, xmm0
    movapd    xmm1, xmmword ptr [ExSse2ExpSixtyFourOverLn2]
    movapd    xmm6, xmmword ptr [ExSse2ExpRoundingShifter]
    movapd    xmm2, xmmword ptr [ExSse2ExpLn2Over64High]
    movapd    xmm3, xmmword ptr [ExSse2ExpLn2Over64Low]
    pextrw    eax, xmm0, 3
    and       eax, 0x7fff
    mov       edx, 0x408f
    sub       edx, eax
    sub       eax, 0x3c90
    or        edx, eax
    cmp       edx, 0x80000000
    jae       .LExp_77C5175E

    /* k = round(x*64/ln2), r = x - k*ln2/64 (high and low parts of ln2/64); */
    /* j = k mod 64 selects 2^(j/64), m = k div 64 is the binary exponent */
    mulpd     xmm1, xmm0
    addpd     xmm1, xmm6
    movapd    xmm7, xmm1
    subpd     xmm1, xmm6
    mulpd     xmm2, xmm1
    movapd    xmm4, xmmword ptr [ExSse2ExpPolynomialHigh]
    mulpd     xmm3, xmm1
    movapd    xmm5, xmmword ptr [ExSse2ExpPolynomialLow]
    subpd     xmm0, xmm2
    movd      eax, xmm7
    mov       ecx, eax
    and       ecx, 0x3f
    shl       ecx, 4
    sar       eax, 6
    mov       edx, eax
    subpd     xmm0, xmm3
    movapd    xmm2, xmmword ptr [ecx + ExSse2ExpTwoToJOver64]
    mulpd     xmm4, xmm0
    movapd    xmm1, xmm0
    mulpd     xmm0, xmm0
    addpd     xmm5, xmm4
    mulsd     xmm0, xmm0
    addsd     xmm1, xmm2
    unpckhpd  xmm2, xmm2
    movdqa    xmm6, xmmword ptr [ExSse2ExpScaleMask]
    pand      xmm7, xmm6
    movdqa    xmm6, xmmword ptr [ExSse2ExpScaleBias]
    paddq     xmm7, xmm6
    psllq     xmm7, 0x2e
    mulpd     xmm0, xmm5
    addsd     xmm1, xmm0
    orpd      xmm2, xmm7
    unpckhpd  xmm0, xmm0
    addsd     xmm0, xmm1

    /* 2^m inside the normal range: T*p + T, T = 2^(j/64) * 2^m */
    add       edx, 0x37e
    cmp       edx, 0x77c
    ja        .LExp_77C515F3
    mulsd     xmm0, xmm2
    sub       esp, 0x10
    addsd     xmm0, xmm2
    movlpd    qword ptr [esp + 4], xmm0
    fld       qword ptr [esp + 4]
    add       esp, 0x10
    ret

    /* 2^m outside it: scale in two steps on the x87 unit at 64-bit precision */
    /* (the caller's control word restored after), then check what came out */
.LExp_77C515F3:
    sub       esp, 0x12
    wait
    fnstcw    word ptr [esp + 0x10]
    mov       dx, word ptr [esp + 0x10]
    or        dx, 0x300
    mov       word ptr [esp], dx
    fldcw     word ptr [esp]
    mov       edx, eax
    sar       eax, 1
    sub       edx, eax
    movdqa    xmm6, xmmword ptr [ExSse2ExpSignExponentMask]
    pandn     xmm6, xmm2
    add       eax, 0x3ff
    movd      xmm3, eax
    psllq     xmm3, 0x34
    orpd      xmm6, xmm3
    add       edx, 0x3ff
    movd      xmm4, edx
    psllq     xmm4, 0x34
    movlpd    qword ptr [esp], xmm0
    fld       qword ptr [esp]
    movlpd    qword ptr [esp + 8], xmm6
    fld       qword ptr [esp + 8]
    fmul      st(1), st(0)
    faddp     st(1)
    movlpd    qword ptr [esp], xmm4
    fld       qword ptr [esp]
    fmulp     st(1)
    fstp      qword ptr [esp]
    movlpd    xmm0, qword ptr [esp]
    fldcw     word ptr [esp + 0x10]
    add       esp, 0x12
    pextrw    ecx, xmm0, 3
    and       ecx, 0x7ff0
    cmp       ecx, 0x7ff0
    jae       .LExp_77C516A8
    cmp       ecx, 0
    je        .LExp_77C516AF
    jmp       .LExp_77C516E2

    /* overflow: code 14; underflow: code 15 -- reported with the result so far */
.LExp_77C516A8:
    mov       edx, 0xe
    jmp       .LExp_77C516B4
.LExp_77C516AF:
    mov       edx, 0xf
.LExp_77C516B4:
    sub       esp, 0x1c
    movlpd    qword ptr [esp + 0x10], xmm0
    mov       dword ptr [esp + 0xc], edx
    mov       edx, esp
    add       edx, 0x10
    mov       dword ptr [esp + 8], edx
    add       edx, 0x10
    mov       dword ptr [esp + 4], edx
    mov       dword ptr [esp], edx
    call      _ExMsvcrtLibmErrorSupport
    movlpd    xmm0, qword ptr [esp + 0x10]
    add       esp, 0x1c
.LExp_77C516E2:
    sub       esp, 0x10
    movlpd    qword ptr [esp + 4], xmm0
    fld       qword ptr [esp + 4]
    add       esp, 0x10
    ret

    /* |x| >= 1024 or not finite: a finite x overflows (DBL_MAX squared, code 14) */
    /* or underflows (DBL_MIN squared, code 15); +inf gives +inf, -inf +0, a NaN is */
    /* reported (code 1002) */
.LExp_77C516F3:
    cmp       eax, 0x7ff00000
    jae       .LExp_77C5172B
    mov       eax, dword ptr [esp + 8]
    cmp       eax, 0x80000000
    jae       .LExp_77C51718
    movlpd    xmm0, qword ptr [ExSse2ExpLargest]
    mulsd     xmm0, xmm0
    mov       edx, 0xe
    jmp       .LExp_77C516B4
.LExp_77C51718:
    movlpd    xmm0, qword ptr [ExSse2ExpSmallestNormal]
    mulsd     xmm0, xmm0
    mov       edx, 0xf
    jmp       .LExp_77C516B4
.LExp_77C5172B:
    mov       edx, dword ptr [esp + 4]
    cmp       eax, 0x7ff00000
    ja        .LExp_77C51754
    cmp       edx, 0
    jne       .LExp_77C51754
    mov       eax, dword ptr [esp + 8]
    cmp       eax, 0x7ff00000
    jne       .LExp_77C5174D
    fld       qword ptr [ExSse2ExpPositiveInfinity]
    ret
.LExp_77C5174D:
    fld       qword ptr [ExSse2ExpZero]
    ret
.LExp_77C51754:
    mov       edx, 0x3ea
    jmp       .LExp_77C516B4

    /* |x| < 2^-54: 1 + x */
.LExp_77C5175E:
    mov       eax, dword ptr [esp + 8]
    and       eax, 0x7fffffff
    cmp       eax, 0x40900000
    jae       .LExp_77C516F3
    movlpd    xmm0, qword ptr [esp + 4]
    addsd     xmm0, qword ptr [ExSse2ExpOne]
    sub       esp, 0x10
    movlpd    qword ptr [esp + 4], xmm0
    fld       qword ptr [esp + 4]
    add       esp, 0x10
    ret

/*===========================================================================
  log -- Windows XP's __CIlog_pentium4 (msvcrt 77C519A0) and __log_pentium4
  (77C519B8).

  ExMsvcrtSse2Log(double x): cdecl, the result in st(0).
  ExMsvcrtSse2CIlog: x in st(0) (popped), the result in st(0).

  x = 2^e * m with m in [1, 2); m's top bits (rounded) select a reciprocal
  r_j close to 1/m from a 65-entry table; u = m*r_j - 1 is small and is
  formed in two pieces (the top bits of m exactly, then the rest), and
  log(x) = e*ln2 + log(1/r_j) + u + p(u), with ln2 and log(1/r_j) (a second
  table) each split into a high and a low part so the sum is formed with
  little rounding; p is a polynomial evaluated in two packed halves.
    a subnormal x       scaled by 2^52 first (e corrected);
    x = 1               +0 exactly (the table entry and u are both 0);
    x = 0               -inf, reported (code 2, _SING "log": ERANGE);
    x < 0, -inf         a NaN, reported (code 3, _DOMAIN "log": EDOM);
    x = +inf            +inf;
    NaN                 reported (code 1000, _DOMAIN "log").
===========================================================================*/

    /* the x87-stack entry: pop x into a 16-byte aligned slot and run the body */
    .globl _ExMsvcrtSse2CIlog
_ExMsvcrtSse2CIlog:
    push      ebp
    mov       ebp, esp
    sub       esp, 8
    and       esp, 0xfffffff0
    fstp      qword ptr [esp]
    movq      xmm0, qword ptr [esp]
    call      .LLog_77C519BE
    leave
    ret

    /* x; EDX = an exponent correction (non-zero for a scaled subnormal) */
    .globl _ExMsvcrtSse2Log
_ExMsvcrtSse2Log:
    movlpd    xmm0, qword ptr [esp + 4]
.LLog_77C519BE:
    mov       edx, 0

    /* m = x's mantissa with exponent 0 (in [1, 2)); its rounded top bits select */
    /* the reciprocal r and log(1/r) (high, low); u = m*r - 1 in two pieces */
.LLog_77C519C3:
    movapd    xmm5, xmm0
    unpcklpd  xmm0, xmm0
    psrlq     xmm5, 0x34
    pextrw    ecx, xmm5, 0
    movapd    xmm1, xmmword ptr [ExSse2LogMantissaMask]
    movapd    xmm3, xmmword ptr [ExSse2LogOnePair]
    movapd    xmm4, xmmword ptr [ExSse2LogIndexRounding]
    movapd    xmm6, xmmword ptr [ExSse2LogTopBitsMask]
    andpd     xmm0, xmm1
    orpd      xmm0, xmm3
    addpd     xmm4, xmm0
    pextrw    eax, xmm4, 0
    and       eax, 0x7f0
    movapd    xmm4, xmmword ptr [eax + ExSse2LogReciprocals]
    movapd    xmm7, xmmword ptr [eax + ExSse2LogTableLogarithms]
    andpd     xmm6, xmm0
    subpd     xmm0, xmm6
    mulpd     xmm6, xmm4
    subpd     xmm6, xmm3
    addsd     xmm7, xmm6
    mulpd     xmm0, xmm4
    movapd    xmm4, xmm0
    addpd     xmm0, xmm6
    and       ecx, 0xfff
    sub       ecx, 1
    cmp       ecx, 0x7fd
    ja        .LLog_77C51AFE

    /* a normal positive x: e*ln2 + log(1/r) + u + p(u), p in two packed halves; */
    /* for x = 1 the low part of u is masked off (table pair at +64: x exactly 1) */
    sub       ecx, 0x3fe
    add       ecx, edx
    cvtsi2sd  xmm6, ecx
    unpcklpd  xmm6, xmm6
    shl       ecx, 0xa
    add       eax, ecx
    mov       ecx, 0x10
    mov       edx, 0
    cmp       eax, 0
    cmove     edx, ecx
    movapd    xmm1, xmmword ptr [ExSse2LogPolynomial]
    movapd    xmm3, xmm0
    movapd    xmm2, xmmword ptr [ExSse2LogData + 192]
    mulpd     xmm1, xmm0
    mulpd     xmm3, xmm3
    addpd     xmm1, xmm2
    movapd    xmm2, xmmword ptr [ExSse2LogData + 208]
    mulsd     xmm3, xmm3
    movapd    xmm5, xmmword ptr [ExSse2LogLn2]
    mulpd     xmm6, xmm5
    movapd    xmm5, xmmword ptr [edx + ExSse2LogExactOneMask]
    andpd     xmm4, xmm5
    addpd     xmm7, xmm6
    addpd     xmm7, xmm4
    mulpd     xmm1, xmm0
    mulsd     xmm3, xmm0
    addpd     xmm1, xmm2
    movapd    xmm6, xmm7
    unpckhpd  xmm6, xmm6
    mulpd     xmm1, xmm3
    sub       esp, 0x10
    movapd    xmm0, xmm1
    unpckhpd  xmm1, xmm1
    addsd     xmm0, xmm1
    addsd     xmm0, xmm6
    addsd     xmm0, xmm7
    movlpd    qword ptr [esp + 4], xmm0
    fld       qword ptr [esp + 4]
    add       esp, 0x10
    ret

    /* not a normal positive number: */
.LLog_77C51AFE:
    movlpd    xmm0, qword ptr [esp + 4]
    movapd    xmm1, xmmword ptr [ExSse2LogZeroPair]
    cmpeqsd   xmm1, xmm0
    pextrw    eax, xmm1, 0
    cmp       eax, 0
    ja        .LLog_77C51B63
    cmp       ecx, -1
    je        .LLog_77C51B7E
    cmp       ecx, 0x7fe
    ja        .LLog_77C51B94
    movlpd    xmm0, qword ptr [esp + 4]
    movapd    xmm1, xmmword ptr [ExSse2LogMantissaMask]
    movapd    xmm2, xmmword ptr [ExSse2LogOnePair]
    andpd     xmm0, xmm1
    orpd      xmm0, xmm2
    cmpeqsd   xmm2, xmm0
    pextrw    eax, xmm2, 0
    cmp       eax, 0
    je        .LLog_77C51B5C
    fld       qword ptr [ExSse2LogPositiveInfinity]
    ret
.LLog_77C51B5C:
    mov       edx, 0x3e8
    jmp       .LLog_77C51BB2

    /* x = +-0: -inf (1/0 raises divide-by-zero), code 2 */
.LLog_77C51B63:
    movlpd    xmm2, qword ptr [ExSse2LogOnePair]
    divsd     xmm2, xmm0
    movlpd    xmm1, qword ptr [ExSse2LogNegativeInfinity]
    mov       edx, 2
    jmp       .LLog_77C51BB2

    /* a subnormal: scale by 2^52 and start again with the exponent corrected */
.LLog_77C51B7E:
    movlpd    xmm1, qword ptr [ExSse2LogTwoTo52]
    mulsd     xmm0, xmm1
    mov       edx, 0xffffffcc
    jmp       .LLog_77C519C3

    /* negative (or -inf): a NaN (0/0 raises invalid), code 3; +inf: +inf; a NaN: */
    /* reported, code 1000 */
.LLog_77C51B94:
    add       ecx, 1
    and       ecx, 0x7ff
    cmp       ecx, 0x7ff
    jae       .LLog_77C51BDF
.LLog_77C51BA5:
    xorpd     xmm1, xmm1
    divsd     xmm1, xmm1
    mov       edx, 3
.LLog_77C51BB2:
    sub       esp, 0x1c
    movlpd    qword ptr [esp + 0x10], xmm1
    mov       dword ptr [esp + 0xc], edx
    mov       edx, esp
    add       edx, 0x10
    mov       dword ptr [esp + 8], edx
    add       edx, 0x10
    mov       dword ptr [esp + 4], edx
    mov       dword ptr [esp], edx
    call      _ExMsvcrtLibmErrorSupport
    fld       qword ptr [esp + 0x10]
    add       esp, 0x1c
    ret
.LLog_77C51BDF:
    movlpd    xmm2, qword ptr [esp + 4]
    movlpd    xmm0, qword ptr [esp + 4]
    movd      eax, xmm2
    psrlq     xmm2, 0x20
    movd      ecx, xmm2
    and       ecx, 0xfffff
    or        eax, ecx
    cmp       eax, 0
    je        .LLog_77C51BA5
    mov       edx, 0x3e8
    jmp       .LLog_77C51BB2

/*===========================================================================
  log10 -- Windows XP's __CIlog10_pentium4 (msvcrt 77C51C20) and
  __log10_pentium4 (77C51C38).

  ExMsvcrtSse2Log10(double x): cdecl, the result in st(0).
  ExMsvcrtSse2CIlog10: x in st(0) (popped), the result in st(0).

  log's method with the tables and constants of base 10: the reciprocals
  are scaled by 0.43359375 (log10(e) to a few bits, so u carries the
  conversion), log10(1/r_j) and log10(2) are split into high and low parts,
  and the polynomial's coefficients absorb the rest of log10(e).
    x = 0               -inf, reported (code 8, _SING "log10": ERANGE);
    x < 0, -inf         a NaN, reported (code 9, _DOMAIN "log10": EDOM);
    x = +inf            +inf;
    NaN                 reported (code 1001, _DOMAIN "log10").
===========================================================================*/

    /* the x87-stack entry: pop x into a 16-byte aligned slot and run the body */
    .globl _ExMsvcrtSse2CIlog10
_ExMsvcrtSse2CIlog10:
    push      ebp
    mov       ebp, esp
    sub       esp, 8
    and       esp, 0xfffffff0
    fstp      qword ptr [esp]
    movq      xmm0, qword ptr [esp]
    call      .LLog10_77C51C3E
    leave
    ret

    /* x; EDX = an exponent correction (non-zero for a scaled subnormal) */
    .globl _ExMsvcrtSse2Log10
_ExMsvcrtSse2Log10:
    movlpd    xmm0, qword ptr [esp + 4]
.LLog10_77C51C3E:
    mov       edx, 0

    /* log's reduction with base-10 tables: the reciprocals scaled by 0.43359375 */
.LLog10_77C51C43:
    movapd    xmm5, xmm0
    unpcklpd  xmm0, xmm0
    psrlq     xmm5, 0x34
    pextrw    ecx, xmm5, 0
    movapd    xmm1, xmmword ptr [ExSse2Log10MantissaMask]
    movapd    xmm2, xmmword ptr [ExSse2Log10Log10EShort]
    movapd    xmm3, xmmword ptr [ExSse2Log10OnePair]
    movapd    xmm4, xmmword ptr [ExSse2Log10IndexRounding]
    movapd    xmm6, xmmword ptr [ExSse2Log10TopBitsMask]
    andpd     xmm0, xmm1
    orpd      xmm0, xmm3
    addpd     xmm4, xmm0
    pextrw    eax, xmm4, 0
    and       eax, 0x7f0
    movapd    xmm4, xmmword ptr [eax + ExSse2Log10Reciprocals]
    movapd    xmm7, xmmword ptr [eax + ExSse2Log10TableLogarithms]
    andpd     xmm6, xmm0
    subpd     xmm0, xmm6
    mulpd     xmm6, xmm4
    subpd     xmm6, xmm2
    addsd     xmm7, xmm6
    mulpd     xmm0, xmm4
    movapd    xmm4, xmm0
    addpd     xmm0, xmm6
    and       ecx, 0xfff
    sub       ecx, 1
    cmp       ecx, 0x7fd
    ja        .LLog10_77C51D96

    /* a normal positive x: e*log10(2) + log10(1/r) + the polynomial */
    sub       ecx, 0x3fe
    add       ecx, edx
    cvtsi2sd  xmm6, ecx
    unpcklpd  xmm6, xmm6
    shl       ecx, 0xa
    add       eax, ecx
    mov       ecx, 0x10
    mov       edx, 0
    cmp       eax, 0
    cmove     edx, ecx
    movapd    xmm1, xmmword ptr [ExSse2Log10Polynomial]
    movapd    xmm3, xmm0
    movapd    xmm2, xmmword ptr [ExSse2Log10Data + 208]
    mulpd     xmm1, xmm0
    mulpd     xmm3, xmm3
    addpd     xmm1, xmm2
    movapd    xmm2, xmmword ptr [ExSse2Log10Data + 224]
    mulsd     xmm3, xmm3
    movapd    xmm5, xmmword ptr [ExSse2Log10Log10Of2]
    mulpd     xmm6, xmm5
    movapd    xmm5, xmmword ptr [edx + ExSse2Log10ExactOneMask]
    andpd     xmm4, xmm5
    addpd     xmm7, xmm6
    addpd     xmm7, xmm4
    mulpd     xmm1, xmm0
    mulsd     xmm3, xmm0
    addpd     xmm1, xmm2
    movapd    xmm2, xmmword ptr [ExSse2Log10PolynomialLast]
    mulpd     xmm2, xmm0
    movapd    xmm6, xmm7
    unpckhpd  xmm6, xmm6
    mulpd     xmm1, xmm3
    sub       esp, 0x10
    movapd    xmm0, xmm1
    addpd     xmm1, xmm2
    unpckhpd  xmm0, xmm0
    addsd     xmm0, xmm1
    addsd     xmm0, xmm6
    addsd     xmm0, xmm7
    movlpd    qword ptr [esp + 4], xmm0
    fld       qword ptr [esp + 4]
    add       esp, 0x10
    ret

    /* not a normal positive number: */
.LLog10_77C51D96:
    movlpd    xmm0, qword ptr [esp + 4]
    movapd    xmm1, xmmword ptr [ExSse2Log10ZeroPair]
    cmpeqsd   xmm1, xmm0
    pextrw    eax, xmm1, 0
    cmp       eax, 0
    ja        .LLog10_77C51DFB
    cmp       ecx, -1
    je        .LLog10_77C51E16
    cmp       ecx, 0x7fe
    ja        .LLog10_77C51E2C
    movlpd    xmm0, qword ptr [esp + 4]
    movapd    xmm1, xmmword ptr [ExSse2Log10MantissaMask]
    movapd    xmm2, xmmword ptr [ExSse2Log10OnePair]
    andpd     xmm0, xmm1
    orpd      xmm0, xmm2
    cmpeqsd   xmm2, xmm0
    pextrw    eax, xmm2, 0
    cmp       eax, 0
    je        .LLog10_77C51DF4
    fld       qword ptr [ExSse2Log10PositiveInfinity]
    ret
.LLog10_77C51DF4:
    mov       edx, 0x3e9
    jmp       .LLog10_77C51E4A

    /* x = +-0: -inf (1/0 raises divide-by-zero), code 8 */
.LLog10_77C51DFB:
    movlpd    xmm2, qword ptr [ExSse2Log10OnePair]
    divsd     xmm2, xmm0
    movlpd    xmm1, qword ptr [ExSse2Log10NegativeInfinity]
    mov       edx, 8
    jmp       .LLog10_77C51E4A

    /* a subnormal: scale by 2^52 and start again with the exponent corrected */
.LLog10_77C51E16:
    movlpd    xmm1, qword ptr [ExSse2Log10TwoTo52]
    mulsd     xmm0, xmm1
    mov       edx, 0xffffffcc
    jmp       .LLog10_77C51C43

    /* negative (or -inf): a NaN (0/0 raises invalid), code 9; +inf: +inf; a NaN: */
    /* reported, code 1001 */
.LLog10_77C51E2C:
    add       ecx, 1
    and       ecx, 0x7ff
    cmp       ecx, 0x7ff
    jae       .LLog10_77C51E77
.LLog10_77C51E3D:
    xorpd     xmm1, xmm1
    divsd     xmm1, xmm1
    mov       edx, 9
.LLog10_77C51E4A:
    sub       esp, 0x1c
    movlpd    qword ptr [esp + 0x10], xmm1
    mov       dword ptr [esp + 0xc], edx
    mov       edx, esp
    add       edx, 0x10
    mov       dword ptr [esp + 8], edx
    add       edx, 0x10
    mov       dword ptr [esp + 4], edx
    mov       dword ptr [esp], edx
    call      _ExMsvcrtLibmErrorSupport
    fld       qword ptr [esp + 0x10]
    add       esp, 0x1c
    ret
.LLog10_77C51E77:
    movlpd    xmm2, qword ptr [esp + 4]
    movlpd    xmm0, qword ptr [esp + 4]
    movd      eax, xmm2
    psrlq     xmm2, 0x20
    movd      ecx, xmm2
    and       ecx, 0xfffff
    or        eax, ecx
    cmp       eax, 0
    je        .LLog10_77C51E3D
    mov       edx, 0x3e9
    jmp       .LLog10_77C51E4A

/*===========================================================================
  pow -- Windows XP's __CIpow_pentium4 (msvcrt 77C51EC0) and __pow_pentium4
  (77C51ED9).

  ExMsvcrtSse2Pow(double x, double y): cdecl, the result in st(0).
  ExMsvcrtSse2CIpow: x in st(1), y in st(0) (both popped), the result in
  st(0).

  pow(x, y) = 2^(y * log2(x)), log2(x) computed in extended precision:
    1. x = 2^e * m; three table reductions bring m close to 1 -- m times a
       reciprocal of its top 8 bits (table 1, with log2 of its inverse in
       table 2), the product times a reciprocal of its next bits (tables 3
       and 4), and once more (tables 5 and 6, the reciprocals carrying
       1/ln2) -- so log2(x) = e + the three table logarithms + a short
       polynomial of the small remainder, kept as a high and a low part;
    2. y * log2(x) is formed as high and low parts (y split into 27-bit
       halves) and rounded to a multiple of 1/128: k;
    3. 2^(y*log2(x)) = 2^(k div 128) * 2^((k mod 128)/128) (table 7, high
       and low parts) * (1 + q(f)), f the remainder, q a polynomial, the
       result's exponent and sign assembled in the integer unit.
  The special cases are Windows XP's, branch for branch (the block comments
  below name them): y = +-0 gives 1 -- reported as code 26 (the result is
  simply 1.0) for x = +-0 and as a domain error for a NaN x (code 29: the
  result is x); a negative x with an integral y gives the power with the
  sign of y's parity (found by shifting y's fraction bits out), with a
  non-integral y a NaN (code 28, _DOMAIN: EDOM); x = +-0 with y < 0 an
  infinity (code 27, _SING: ERANGE); NaNs are reported (codes 29 and 1006);
  infinities give zeros and infinities by the usual rules; a result that
  overflows is reported as code 24 (_OVERFLOW: ERANGE), one that underflows
  as code 25 (_UNDERFLOW). The routine borrows ESI and EDI on its way to a
  result near the ends of the range and restores them.
===========================================================================*/

    /* the x87-stack entry: pop y and then x into a 16-byte aligned frame (x */
    /* first, as the cdecl entry has them) and run the body */
    .globl _ExMsvcrtSse2CIpow
_ExMsvcrtSse2CIpow:
    push      ebp
    mov       ebp, esp
    sub       esp, 0x10
    and       esp, 0xfffffff0
    fxch      st(1)
    fstp      qword ptr [esp]
    fstp      qword ptr [esp + 8]
    call      _ExMsvcrtSse2Pow
    leave
    ret

    /* step 1: m = x's mantissa with exponent 0; its top bits select the first */
    /* reciprocal and log2 of its inverse (tables 1 and 2); ECX/EDX check that x */
    /* is a normal positive number */
    .globl _ExMsvcrtSse2Pow
_ExMsvcrtSse2Pow:
    movlpd    xmm0, qword ptr [esp + 4]
    movlpd    xmm7, qword ptr [ExSse2PowMantissaMask]
    movlpd    xmm2, qword ptr [ExSse2PowOnePair]
    andpd     xmm7, xmm0
    movsd     xmm4, xmm0
    psrlq     xmm0, 0x2c
    pextrw    eax, xmm0, 0
    orpd      xmm7, xmm2
    pextrw    ecx, xmm4, 3
    and       eax, 0xff
    add       eax, 1
    and       eax, 0x1fe
    mulsd     xmm7, qword ptr [eax*4 + ExSse2PowReciprocals1]
    movlpd    xmm5, qword ptr [eax*4 + ExSse2PowReciprocals1]
    add       eax, eax
    movapd    xmm6, xmmword ptr [eax*4 + ExSse2PowLogarithms1]
    mov       edx, 0x7fef
    sub       edx, ecx
    sub       ecx, 0x10
    or        ecx, edx
    cmp       ecx, 0x80000000
    jae       .LPow_77C52227
    mov       ecx, 0
    mov       edx, 0x3fe7f

    /* the exponent of x (as a double) and the second and third reductions */
    /* (tables 3 to 6); log2(x) is assembled as a high and a low part */
.LPow_77C51F56:
    movd      xmm1, edx
    psubq     xmm0, xmm1
    psrlq     xmm0, 8
    cvtdq2pd  xmm0, xmm0
    movlpd    xmm1, qword ptr [ExSse2PowSplitMask]
    movsd     xmm3, xmm7
    psrlq     xmm7, 0x26
    pextrw    eax, xmm7, 0
    andpd     xmm4, xmmword ptr [ExSse2PowMantissaMask]
    and       eax, 0xff
    add       eax, 1
    and       eax, 0x1fe
    mulsd     xmm3, qword ptr [eax*4 + ExSse2PowReciprocals2]
    mulsd     xmm5, qword ptr [eax*4 + ExSse2PowReciprocals2]
    add       eax, eax
    addpd     xmm6, xmmword ptr [eax*4 + ExSse2PowLogarithms2]
    orpd      xmm4, xmmword ptr [ExSse2PowOnePair]
    addsd     xmm6, xmm0
    andpd     xmm1, xmm4
    movsd     xmm2, xmm3
    psrlq     xmm3, 0x1f
    pextrw    eax, xmm3, 0
    movlpd    xmm0, qword ptr [ExSse2PowSplitMask]
    subsd     xmm4, xmm1
    movlpd    xmm7, qword ptr [ExSse2PowMinusOneOverLn2High]
    and       eax, 0x1ff
    add       eax, 1
    and       eax, 0x3fe
    mulsd     xmm5, qword ptr [eax*4 + ExSse2PowReciprocals3]
    mulsd     xmm2, qword ptr [eax*4 + ExSse2PowReciprocals3]
    addpd     xmm6, xmmword ptr [eax*8 + ExSse2PowLogarithms3]
    andpd     xmm0, xmm5
    subsd     xmm5, xmm0
    addsd     xmm7, xmm2
    movsd     xmm3, xmm0
    mulsd     xmm0, xmm1
    mulsd     xmm1, xmm5
    mulsd     xmm3, xmm4
    subsd     xmm2, xmm0
    mulsd     xmm4, xmm5
    movsd     xmm0, xmm6
    subsd     xmm2, xmm1
    addsd     xmm6, xmm7
    movlpd    xmm1, qword ptr [esp + 0xc]
    pextrw    eax, xmm1, 3
    subsd     xmm2, xmm3
    subsd     xmm0, xmm6
    movlpd    xmm3, qword ptr [ExSse2PowSplitMask]
    pextrw    edx, xmm6, 3
    subsd     xmm2, xmm4
    movsd     xmm4, xmm6
    addsd     xmm0, xmm7
    subsd     xmm7, xmm2
    subsd     xmm6, xmm2
    unpcklpd  xmm7, xmm7

    /* step 2: y finite and |y*log2(x)| in range: y*log2(x) in high and low parts, */
    /* rounded to a multiple of 1/128 (k) */
    and       eax, 0x7ff0
    cmp       eax, 0x7ff0
    jae       .LPow_77C52598
    and       edx, 0x7ff0
    sub       eax, 0x3ff0
    add       eax, edx
    mov       edx, 0x40a0
    sub       edx, eax
    sub       eax, 0x3c70
    or        edx, eax
    cmp       edx, 0x80000000
    jae       .LPow_77C52981
.LPow_77C520A8:
    subsd     xmm4, xmm6
    subsd     xmm2, xmm4
    movlpd    xmm4, qword ptr [ExSse2PowSplitMask]
    andpd     xmm3, xmm1
    andpd     xmm4, xmm6
    subsd     xmm0, xmm2
    xorpd     xmm2, xmm2
    mov       edx, 0x4060
    pinsrw    xmm2, edx, 3
    movsd     xmm5, xmm3
    mulsd     xmm3, xmm4
    subsd     xmm6, xmm4
    subsd     xmm1, xmm5
    mulsd     xmm3, xmm2
    mulsd     xmm5, xmm6
    movapd    xmm2, xmmword ptr [ExSse2PowLogPolynomial]
    mulsd     xmm4, xmm1
    cvtsd2si  eax, xmm3
    mulsd     xmm6, xmm1
    movapd    xmm1, xmmword ptr [ExSse2PowData + 12400]
    addsd     xmm5, xmm4
    pshufd    xmm4, xmm6, 0xee
    addsd     xmm5, xmm6
    mov       edx, 0x1ff7f
    sub       edx, eax
    add       eax, 0x1e1ff
    or        edx, eax
    sub       eax, 0x1e1ff
    cmp       edx, 0
    jle       .LPow_77C52711

    /* step 3: 2^(k mod 128 / 128) from table 7 times (1 + q(f)), scaled by */
    /* 2^(k div 128); a result that cannot be normal takes the careful road below */
    add       ecx, eax
    and       eax, 0x7f
    and       ecx, 0xffffff80
    add       ecx, 0x1ff80
    addsd     xmm4, xmm0
    movsd     xmm0, xmm3
    addsd     xmm3, qword ptr [ExSse2PowRoundingShifter]
    mulpd     xmm2, xmm7
    subsd     xmm3, qword ptr [ExSse2PowRoundingShifter]
    mulpd     xmm7, xmm7
    subsd     xmm0, xmm3
    add       eax, eax
    add       eax, eax
    add       eax, eax
    add       eax, eax
    movapd    xmm3, xmmword ptr [eax + ExSse2PowTwoToJOver128]
    movapd    xmm6, xmmword ptr [ExSse2PowExp2Polynomial]
    mulpd     xmm1, xmm7
    addpd     xmm2, xmm1
    pshufd    xmm1, xmm2, 0xee
    mulsd     xmm2, xmm7
    xorpd     xmm7, xmm7
    mov       edx, 0x3f80
    addsd     xmm2, xmm1
    pinsrw    xmm7, edx, 3
    addsd     xmm2, xmm4
    movlpd    xmm4, qword ptr [ExSse2PowLn2]
    movd      xmm1, ecx
    mulsd     xmm2, qword ptr [esp + 0xc]
    mulsd     xmm0, xmm7
    psllq     xmm1, 0x2d
    pshufd    xmm1, xmm1, 0x44
    movapd    xmm7, xmmword ptr [ExSse2PowData + 14544]
    addsd     xmm5, xmm2
    mulpd     xmm3, xmm1
    addsd     xmm0, xmm5
    unpcklpd  xmm0, xmm0
    mulpd     xmm6, xmm0
    mulsd     xmm4, xmm0
    mulpd     xmm0, xmm0
    addpd     xmm7, xmm6
    mulpd     xmm7, xmm0
    mulsd     xmm0, xmm3
    pshufd    xmm6, xmm7, 0xee
    mulsd     xmm0, xmm7
    pshufd    xmm5, xmm3, 0xee
    mulsd     xmm6, xmm3
    mulsd     xmm4, xmm3
    addsd     xmm0, xmm5
    sub       esp, 0x10
    addsd     xmm0, xmm6
    addsd     xmm0, xmm4
    addsd     xmm0, xmm3
    movlpd    qword ptr [esp + 4], xmm0
    fld       qword ptr [esp + 4]
    add       esp, 0x10
    ret

    /* x is not a normal positive number: y = 0, NaNs, x <= 0, subnormal x */
.LPow_77C52227:
    movlpd    xmm1, qword ptr [esp + 0xc]
    movlpd    xmm3, qword ptr [ExSse2PowAbsoluteMask]
    movd      eax, xmm1
    movsd     xmm2, xmm1
    andpd     xmm1, xmm3
    psrlq     xmm1, 0x20
    movd      ecx, xmm1
    cmp       ecx, 0x7ff00000
    jae       .LPow_77C52330
    or        eax, ecx
    cmp       eax, 0
    je        .LPow_77C52674
    cmp       edx, 0
    jge       .LPow_77C5236F
    neg       edx
    add       edx, 0x7fef
    psllq     xmm3, 0x34
    orpd      xmm2, xmm3
    mov       ecx, 0x3f3
    movd      xmm3, ecx
    psrlq     xmm1, 0x14
    psubd     xmm1, xmm3
    pxor      xmm3, xmm3
    pmaxsw    xmm1, xmm3
    psllq     xmm2, xmm1
    pcmpeqd   xmm2, xmm3
    pmovmskb  eax, xmm2
    mov       ecx, edx
    and       edx, 0x7fff
    cmp       edx, 0x7ff0
    jae       .LPow_77C52458
    and       eax, 0xff
    cmp       eax, 0xff
    jne       .LPow_77C52551
    movlpd    xmm1, qword ptr [esp + 0xc]
    movlpd    xmm2, qword ptr [esp + 0xc]
    mov       ecx, 0x3f4
    movd      xmm3, ecx
    andpd     xmm1, xmmword ptr [ExSse2PowAbsoluteMask]
    psrlq     xmm1, 0x34
    psubd     xmm1, xmm3
    movlpd    xmm3, qword ptr [ExSse2PowNegativeZero]
    psllq     xmm2, xmm1
    pcmpeqd   xmm2, xmm3
    pmovmskb  eax, xmm2
    and       eax, 0xff
    mov       ecx, 0x3ff01
    add       ecx, eax
    and       ecx, 0x40000
    cmp       edx, 0x10
    jb        .LPow_77C52374
    mov       edx, 0xbfe7f
    movlpd    xmm3, qword ptr [ExSse2PowMantissaMask]
    movlpd    xmm2, qword ptr [ExSse2PowOnePair]
    jmp       .LPow_77C51F56
.LPow_77C52330:
    movlpd    xmm7, qword ptr [esp + 4]
    movlpd    xmm4, qword ptr [esp + 4]
    movd      edx, xmm7
    psrlq     xmm7, 0x20
    movd      eax, xmm7
    mov       ecx, eax
    and       eax, 0x7fffffff
    cmp       eax, 0x7ff00000
    jb        .LPow_77C525EC
    ja        .LPow_77C5253F
    cmp       edx, 0
    ja        .LPow_77C5253F
    jmp       .LPow_77C525EC

    /* x is +0 or a subnormal (a negative one with its sign set aside): +0 is */
    /* handled below, a subnormal is scaled by 2^64 and the reduction starts again */
.LPow_77C5236F:
    mov       ecx, 0
.LPow_77C52374:
    xorpd     xmm0, xmm0
    mov       eax, 0x43f0
    pinsrw    xmm0, eax, 3
    movlpd    xmm7, qword ptr [ExSse2PowMantissaMask]
    movlpd    xmm2, qword ptr [ExSse2PowOnePair]
    mulsd     xmm0, xmm4
    movd      edx, xmm4
    psrlq     xmm4, 0x20
    movd      eax, xmm4
    cmp       edx, 0
    je        .LPow_77C523FA
.LPow_77C523A8:
    andpd     xmm7, xmm0
    movsd     xmm4, xmm0
    andpd     xmm0, xmmword ptr [ExSse2PowAbsoluteMask]
    psrlq     xmm0, 0x2c
    pextrw    eax, xmm0, 0
    orpd      xmm7, xmm2
    and       eax, 0xff
    add       eax, 1
    and       eax, 0x1fe
    mulsd     xmm7, qword ptr [eax*4 + ExSse2PowReciprocals1]
    movlpd    xmm5, qword ptr [eax*4 + ExSse2PowReciprocals1]
    add       eax, eax
    movapd    xmm6, xmmword ptr [eax*4 + ExSse2PowLogarithms1]
    mov       edx, 0x43e7f
    jmp       .LPow_77C51F56
.LPow_77C523FA:
    mov       edx, eax
    and       edx, 0x7fffffff
    cmp       edx, 0
    jne       .LPow_77C523A8
    mov       edx, dword ptr [esp + 0x10]
    and       edx, 0x80000000
    cmp       edx, 0
    je        .LPow_77C52447
    shl       ecx, 0xd
    and       eax, ecx
    mov       edx, 0x7ff00000
    or        edx, eax
    movd      xmm0, edx
    psllq     xmm0, 0x20
    movlpd    xmm1, qword ptr [ExSse2PowOnePair]
    movlpd    xmm2, qword ptr [esp + 4]
    divsd     xmm1, xmm2
    mov       edx, 0x1b
    jmp       .LPow_77C526E1
.LPow_77C52447:
    shl       ecx, 0xd
    and       eax, ecx
    cmp       eax, 0
    jne       .LPow_77C524F9
    fldz
    ret

    /* x is a NaN or an infinity: */
.LPow_77C52458:
    movlpd    xmm3, qword ptr [ExSse2PowMantissaMask]
    xorpd     xmm1, xmm1
    andpd     xmm3, xmm4
    pcmpeqd   xmm1, xmm3
    pmovmskb  ecx, xmm1
    and       ecx, 0xff
    cmp       ecx, 0xff
    jne       .LPow_77C5253F
    pextrw    ecx, xmm4, 3
    and       ecx, 0x8000
    cmp       ecx, 0
    je        .LPow_77C52523
    and       eax, 0xff
    cmp       eax, 0xff
    jne       .LPow_77C52507
    movlpd    xmm1, qword ptr [esp + 0xc]
    movlpd    xmm2, qword ptr [esp + 0xc]
    mov       ecx, 0x3f4
    movd      xmm3, ecx
    andpd     xmm1, xmmword ptr [ExSse2PowAbsoluteMask]
    psrlq     xmm1, 0x34
    psubd     xmm1, xmm3
    pxor      xmm3, xmm3
    psllq     xmm2, xmm1
    pcmpeqd   xmm2, xmm3
    pmovmskb  eax, xmm2
    and       eax, 0xff
    cmp       eax, 0xff
    je        .LPow_77C52507
    movlpd    xmm1, qword ptr [esp + 0xc]
    pextrw    eax, xmm1, 3
    and       eax, 0x8000
    cmp       eax, 0
    je        .LPow_77C52500
.LPow_77C524F9:
    fld       qword ptr [ExSse2PowNegativeZero]
    ret
.LPow_77C52500:
    fld       qword ptr [ExSse2PowNegativeInfinity]
    ret
.LPow_77C52507:
    movlpd    xmm1, qword ptr [esp + 0xc]
    pextrw    eax, xmm1, 3
    and       eax, 0x8000
    cmp       eax, 0
    je        .LPow_77C5265E
    fldz
    ret
.LPow_77C52523:
    movlpd    xmm1, qword ptr [esp + 0xc]
    pextrw    eax, xmm1, 3
    and       eax, 0x8000
    cmp       eax, 0
    je        .LPow_77C5265E
    fldz
    ret

    /* a NaN in x: x + x (quiet), code 1006 */
.LPow_77C5253F:
    addsd     xmm4, xmm4
    movsd     xmm0, xmm4
    mov       edx, 0x3ee
    jmp       .LPow_77C526E1
.LPow_77C52551:
    movlpd    xmm2, qword ptr [esp + 4]
    movd      eax, xmm2
    psrlq     xmm2, 0x20
    movd      edx, xmm2
    and       edx, 0x7fffffff
    or        eax, edx
    mov       ecx, 0
    cmp       eax, 0
    je        .LPow_77C523FA
    movlpd    xmm1, qword ptr [ExSse2PowNaNPattern]
    movlpd    xmm0, qword ptr [ExSse2PowDefaultNaN]
    mulsd     xmm1, xmm1
    mov       edx, 0x1c
    jmp       .LPow_77C526E1

    /* y is a NaN or an infinity: */
.LPow_77C52598:
    movlpd    xmm4, qword ptr [esp + 4]
    movlpd    xmm2, qword ptr [esp + 0xc]
    movd      eax, xmm4
    cmp       eax, 0
    jne       .LPow_77C525EC
    psrlq     xmm4, 0x20
    movd      edx, xmm4
    cmp       edx, 0x3ff00000
    je        .LPow_77C526CA
    cmp       edx, 0xbff00000
    jne       .LPow_77C525EC
    movlpd    xmm3, qword ptr [ExSse2PowMantissaMask]
    xorpd     xmm1, xmm1
    andpd     xmm3, xmm2
    pcmpeqd   xmm1, xmm3
    pmovmskb  eax, xmm1
    cmp       eax, 0xff
    jne       .LPow_77C52665
    fld1
    ret
.LPow_77C525EC:
    movlpd    xmm3, qword ptr [ExSse2PowMantissaMask]
    xorpd     xmm1, xmm1
    andpd     xmm3, xmm2
    pcmpeqd   xmm1, xmm3
    pmovmskb  eax, xmm1
    and       eax, 0xff
    cmp       eax, 0xff
    jne       .LPow_77C52665
    pextrw    eax, xmm2, 3
    movlpd    xmm4, qword ptr [esp + 4]
    and       eax, 0x8000
    xor       ecx, 0xbff00000
    or        edx, ecx
    cmp       edx, 0
    je        .LPow_77C526CA
    cmp       eax, 0
    je        .LPow_77C5264A
    pextrw    eax, xmm4, 3
    and       eax, 0x7ff0
    cmp       eax, 0x3ff0
    jb        .LPow_77C5265E
    fldz
    ret
.LPow_77C5264A:
    pextrw    eax, xmm4, 3
    and       eax, 0x7ff0
    cmp       eax, 0x3ff0
    jae       .LPow_77C5265E
    fldz
    ret
.LPow_77C5265E:
    fld       qword ptr [ExSse2PowPositiveInfinity]
    ret
.LPow_77C52665:
    addsd     xmm2, xmm2
    movsd     xmm0, xmm2
    mov       edx, 0x3ee
    jmp       .LPow_77C526E1

    /* y = +-0: 1 (code 26: the result becomes 1.0); a NaN x is reported (code 29) */
.LPow_77C52674:
    movd      eax, xmm4
    psrlq     xmm4, 0x20
    movd      edx, xmm4
    and       edx, 0x7fffffff
    mov       ecx, eax
    or        eax, edx
    movlpd    xmm0, qword ptr [ExSse2PowOnePair]
    mov       edx, 0x1a
    cmp       eax, 0
    je        .LPow_77C526E1
    movd      eax, xmm4
    mov       edx, 0x1d
    and       eax, 0x7fffffff
    cmp       eax, 0x7ff00000
    ja        .LPow_77C526E1
    jb        .LPow_77C526B9
    cmp       ecx, 0
    ja        .LPow_77C526E1
.LPow_77C526B9:
    sub       esp, 0x10
    movlpd    qword ptr [esp + 4], xmm0
    fld       qword ptr [esp + 4]
    add       esp, 0x10
    ret
.LPow_77C526CA:
    movlpd    xmm1, qword ptr [ExSse2PowDefaultNaN]
    movlpd    xmm0, qword ptr [esp + 0xc]
    addsd     xmm0, xmm1
    mov       edx, 0x1c

    /* report to __libm_error_support (EDX = the code, XMM0 = the result so far): */
    /* argument1 = &x, argument2 = &y */
.LPow_77C526E1:
    sub       esp, 0x1c
    movlpd    qword ptr [esp + 0x10], xmm0
    mov       dword ptr [esp + 0xc], edx
    mov       edx, esp
    add       edx, 0x10
    mov       dword ptr [esp + 8], edx
    add       edx, 0x18
    mov       dword ptr [esp + 4], edx
    sub       edx, 8
    mov       dword ptr [esp], edx
    call      _ExMsvcrtLibmErrorSupport
    fld       qword ptr [esp + 0x10]
    add       esp, 0x1c
    ret

    /* the result's exponent would leave the normal range: scale in parts with the */
    /* help of ESI and EDI, then check for overflow (code 24) or underflow (code 25) */
.LPow_77C52711:
    cmp       eax, 0
    jle       .LPow_77C5273E
    cmp       eax, 0x40000
    jae       .LPow_77C5295D
    push      esi
    mov       edx, eax
    and       eax, 0x7f
    add       ecx, 0x3ff00
    sub       edx, 0x80
    and       edx, 0xffffff80
    push      edi
    mov       edi, 0x3ff0
    jmp       .LPow_77C52764
.LPow_77C5273E:
    cmp       eax, 0xfffc0200
    jle       .LPow_77C5293A
    push      esi
    mov       edx, eax
    and       eax, 0x7f
    add       ecx, 0x80
    and       edx, 0xffffff80
    add       edx, 0x3fe80
    push      edi
    mov       edi, 0
.LPow_77C52764:
    addsd     xmm4, xmm0
    movsd     xmm0, xmm3
    addsd     xmm3, qword ptr [ExSse2PowRoundingShifter]
    mov       esi, edx
    sub       esi, 0x1ff80
    mulpd     xmm2, xmm7
    subsd     xmm3, qword ptr [ExSse2PowRoundingShifter]
    mulpd     xmm7, xmm7
    subsd     xmm0, xmm3
    add       eax, eax
    add       eax, eax
    add       eax, eax
    add       eax, eax
    movapd    xmm3, xmmword ptr [eax + ExSse2PowTwoToJOver128]
    movapd    xmm6, xmmword ptr [ExSse2PowExp2Polynomial]
    mulpd     xmm1, xmm7
    addpd     xmm2, xmm1
    pshufd    xmm1, xmm2, 0xee
    mulsd     xmm2, xmm7
    addsd     xmm2, xmm1
    addsd     xmm2, xmm4
    movlpd    xmm4, qword ptr [ExSse2PowLn2]
    movd      xmm1, edx
    sub       edx, 0x1ff80
    neg       edx
    sar       edx, 7
    add       edx, 2
    mov       eax, edx
    and       eax, 0x20
    add       edx, eax
    xorpd     xmm7, xmm7
    mov       eax, 0x3f80
    pinsrw    xmm7, eax, 3
    mulsd     xmm2, qword ptr [esp + 0x14]
    mulsd     xmm0, xmm7
    psllq     xmm1, 0x2d
    pshufd    xmm1, xmm1, 0x44
    movapd    xmm7, xmmword ptr [ExSse2PowData + 14544]
    addsd     xmm5, xmm2
    mulpd     xmm3, xmm1
    addsd     xmm0, xmm5
    unpcklpd  xmm0, xmm0
    mulpd     xmm6, xmm0
    mulsd     xmm4, xmm0
    mulpd     xmm0, xmm0
    addpd     xmm7, xmm6
    mulpd     xmm7, xmm0
    mulsd     xmm0, xmm3
    pshufd    xmm6, xmm7, 0xee
    mulsd     xmm0, xmm7
    pshufd    xmm5, xmm3, 0xee
    mulsd     xmm6, xmm3
    mulsd     xmm4, xmm3
    movd      xmm7, ecx
    psllq     xmm7, 0x2d
    movd      xmm2, edx
    pcmpeqd   xmm1, xmm1
    psllq     xmm1, xmm2
    addsd     xmm0, xmm5
    addsd     xmm0, xmm6
    andpd     xmm1, xmm3
    addsd     xmm0, xmm4
    xorpd     xmm6, xmm6
    pcmpeqd   xmm4, xmm4
    psllq     xmm4, xmm2
    subsd     xmm3, xmm1
    movsd     xmm2, xmm1
    addsd     xmm1, xmm0
    andpd     xmm1, xmm4
    pinsrw    xmm6, edi, 3
    pop       edi
    subsd     xmm2, xmm1
    addsd     xmm0, xmm2
    addsd     xmm0, xmm3
    cmp       esi, 0
    jg        .LPow_77C528F0
    pop       esi
    mulsd     xmm0, xmm7
    mulsd     xmm1, xmm7
    addsd     xmm0, xmm1
    mulsd     xmm6, xmm0
    addsd     xmm0, xmm6
    pextrw    eax, xmm0, 3
    and       eax, 0x7ff0
    mov       edx, 0x18
    cmp       eax, 0x7ff0
    je        .LPow_77C526E1
    mov       edx, 0x19
    cmp       eax, 0
    je        .LPow_77C526E1
    sub       esp, 0x10
    movlpd    qword ptr [esp + 4], xmm0
    fld       qword ptr [esp + 4]
    add       esp, 0x10
    ret
.LPow_77C528F0:
    pop       esi
    addsd     xmm0, xmm1
    mulsd     xmm0, xmm7
    mulsd     xmm6, xmm0
    addsd     xmm0, xmm6
    pextrw    eax, xmm0, 3
    and       eax, 0x7ff0
    mov       edx, 0x18
    cmp       eax, 0x7ff0
    je        .LPow_77C526E1
    mov       edx, 0x19
    cmp       eax, 0
    je        .LPow_77C526E1
    sub       esp, 0x10
    movlpd    qword ptr [esp + 4], xmm0
    fld       qword ptr [esp + 4]
    add       esp, 0x10
    ret

    /* certain underflow: DBL_MIN squared with the result's sign, code 25 */
.LPow_77C5293A:
    movlpd    xmm0, qword ptr [ExSse2PowSmallestNormal]
    movd      xmm1, ecx
    mulsd     xmm0, xmm0
    psllq     xmm1, 0x2d
    orpd      xmm0, xmm1
    mov       edx, 0x19
    jmp       .LPow_77C526E1

    /* certain overflow: an infinity with the result's sign, code 24 */
.LPow_77C5295D:
    mov       edx, 0x18
    cmp       ecx, 0
    je        .LPow_77C52974
    movlpd    xmm0, qword ptr [ExSse2PowNegativeInfinity]
    jmp       .LPow_77C526E1
.LPow_77C52974:
    movlpd    xmm0, qword ptr [ExSse2PowPositiveInfinity]
    jmp       .LPow_77C526E1

    /* y*log2(x) outside the main range: decide between a plain 1, a certain */
    /* overflow and a certain underflow */
.LPow_77C52981:
    pshufd    xmm4, xmm1, 0x44
    mulpd     xmm4, xmm6
    pextrw    eax, xmm4, 3
    and       eax, 0x7ff0
    mov       edx, 0x40a0
    sub       edx, eax
    sub       eax, 0x3c70
    or        edx, eax
    cmp       edx, 0x80000000
    jb        .LPow_77C520A8
    cmp       eax, 0x80000000
    jb        .LPow_77C529D5
    or        ecx, 0x1ff80
    movd      xmm0, ecx
    psllq     xmm0, 0x2d
    sub       esp, 0x10
    movlpd    qword ptr [esp + 4], xmm0
    fld       qword ptr [esp + 4]
    add       esp, 0x10
    ret
.LPow_77C529D5:
    movlpd    xmm4, qword ptr [esp + 4]
    pextrw    edx, xmm4, 3
    and       edx, 0x7ff0
    sub       edx, 0x3ff0
    pextrw    eax, xmm1, 3
    xor       eax, edx
    and       eax, 0x8000
    cmp       eax, 0
    jne       .LPow_77C5293A
    jmp       .LPow_77C5295D

/*---------------------------------------------------------------------------
  The routines' constants and tables (read-only), at the layout XP's
  routines read them in: 16-byte aligned, the packed pairs whole. The
  polynomial coefficients are Windows XP's; the table entries are values of
  the functions at the table points, split as the routines use them (a
  high part with few significant bits and the low remainder), and the
  reciprocals the reductions multiply by. The comment of each region says
  what its entries are.
---------------------------------------------------------------------------*/
    .section .rdata,"dr"

/* ceil: 1.0, the fraction-shift bias 1075 (1023 + 52), 0, the exponent mask, */
/* -0. */
    .p2align 4
ExSse2CeilData:
ExSse2CeilOnePair:
    .quad 0x3ff0000000000000, 0x3ff0000000000000
ExSse2CeilFractionShiftBias:
    .quad 0x0000000000000433, 0x0000000000000433    /* 1023 + 52 */
ExSse2CeilZeroPair:
    .quad 0x0000000000000000, 0x0000000000000000
ExSse2CeilExponentMask:
    .quad 0x00000000000007ff, 0x0000000000000000
ExSse2CeilNegativeZero:
    .quad 0x8000000000000000

/* floor: 1.0, the fraction-shift bias 1075, -1 (and 2^52), -0, the exponent */
/* mask. */
    .p2align 4
ExSse2FloorData:
ExSse2FloorOnePair:
    .quad 0x3ff0000000000000, 0x3ff0000000000000
ExSse2FloorFractionShiftBias:
    .quad 0x0000000000000433, 0x0000000000000433    /* 1023 + 52 */
ExSse2FloorMinusOne:
    .quad 0xbff0000000000000, 0x4330000000000000    /* -1 (and 2^52, unused) */
ExSse2FloorNegativeZeroPair:
    .quad 0x8000000000000000, 0x8000000000000000
ExSse2FloorExponentMask:
    .quad 0x00000000000007ff, 0x0000000000000000

/* modf: the mantissa mask, the fraction-shift bias 1075, the sign mask, 0. */
    .p2align 4
ExSse2ModfData:
ExSse2ModfMantissaMask:
    .quad 0x000fffffffffffff, 0x000fffffffffffff
ExSse2ModfFractionShiftBias:
    .quad 0x0000000000000433, 0x0000000000000433    /* 1023 + 52 */
ExSse2ModfSignMask:
    .quad 0x8000000000000000, 0x8000000000000000
ExSse2ModfZeroPair:
    .quad 0x0000000000000000, 0x0000000000000000

/* atan: the infinity and absolute-value masks, +-pi/2 by sign, the table-index */
/* bias, the long polynomial (8 coefficient pairs: the even and odd halves of */
/* P), the short polynomial (4 pairs), 0, -1, 1, 8 (the index offset and the */
/* table limit), 0.375, 1/32, 2^-27, 1.633e16 (beyond it atan is +-pi/2), */
/* DBL_MIN and the tiny constant whose square raises inexact. */
    .p2align 4
ExSse2AtanData:
ExSse2AtanInfinityPair:
    .quad 0x7ff0000000000000, 0x7ff0000000000000
ExSse2AtanAbsoluteMask:
    .quad 0x7fffffffffffffff, 0x7fffffffffffffff
ExSse2AtanHalfPiBySign:
    .quad 0x3ff921fb54442d18, 0xbff921fb54442d18
ExSse2AtanIndexBias:
    .quad 0x0000000000040201, 0x0000000000040201    /* (8.0 bits >> 44) + 1 */
ExSse2AtanLongPolynomial:
    .quad 0x3fd5555555555552, 0x0000000000000000
    .quad 0x3fc249249246aa76, 0xbfc99999999992ac
    .quad 0x3fb745d15933de8a, 0xbfbc71c71b835923
    .quad 0x3fb110f5eeb76eca, 0xbfb3b1390a3b9899
    .quad 0x3faae4492fe3a600, 0xbfae1c1704144b68
    .quad 0x3fa51fa164891abe, 0xbfa8171d55d53138
    .quad 0x3f974721481ca2a2, 0xbfa124ce2388f2cb
    .quad 0x3f66107c30e0b8a5, 0xbf866e5652b14bbd
ExSse2AtanShortPolynomial:
    .quad 0x3fd55555555554eb, 0x0000000000000000
    .quad 0x3fc249249014497e, 0xbfc9999999976718
    .quad 0x3fb7453ba342480f, 0xbfbc71c4eebfb10e
    .quad 0x3fae9be97b0f8d08, 0xbfb39ad683f878c6
ExSse2AtanZeroPair:
    .quad 0x0000000000000000, 0x0000000000000000
ExSse2AtanMinusOnePair:
    .quad 0xbff0000000000000, 0xbff0000000000000
ExSse2AtanOnePair:
    .quad 0x3ff0000000000000, 0x3ff0000000000000
ExSse2AtanIndexOffset:
    .quad 0x4020000000000000, 0x4020000000000000    /* 8: |x| + 8 puts 32|x| in the mantissa */
ExSse2AtanTableLimit:
    .quad 0x4020000000000000, 0x4020000000000000
ExSse2AtanLongPolynomialLimit:
    .quad 0x3fd8000000000000, 0x3fd8000000000000
ExSse2AtanShortPolynomialLimit:
    .quad 0x3fa0000000000000, 0x3fa0000000000000
ExSse2AtanTinyLimit:
    .quad 0x3e40000000000000, 0x3e40000000000000
ExSse2AtanHugeLimit:
    .quad 0x434d02967c31cdb5, 0x434d02967c31cdb5    /* beyond it atan(x) rounds to +-pi/2 */
ExSse2AtanSmallestNormal:
    .quad 0x0010000000000000, 0x0010000000000000
ExSse2AtanTinyForInexact:
    .quad 0x0200000000000000, 0x0000000000000000    /* 2^-991: its square underflows */

/* exp: the sign-and-exponent mask, the masks and bias that turn k into the */
/* exponent of 2^m (k div 64, biased by 1023*64, shifted to bit 52), the */
/* rounding shifter 1.5*2^52, 64/ln2, ln2/64 (high, low), the polynomial */
/* (two pairs), then the 64-entry table of 2^(j/64) -- each entry the low */
/* correction and the mantissa bits of the correctly rounded value -- and 1, */
/* +inf, 0, DBL_MAX, DBL_MIN. */
    .p2align 4
ExSse2ExpData:
ExSse2ExpSignExponentMask:
    .quad 0xfff0000000000000, 0xfff0000000000000
ExSse2ExpScaleMask:
    .quad 0x00000000ffffffc0, 0x00000000ffffffc0
ExSse2ExpScaleBias:
    .quad 0x000000000000ffc0, 0x000000000000ffc0    /* 1023 * 64 */
ExSse2ExpRoundingShifter:
    .quad 0x4338000000000000, 0x4338000000000000    /* 1.5 * 2^52 */
    .quad 0x3c30000000000000, 0x3c30000000000000
ExSse2ExpSixtyFourOverLn2:
    .quad 0x40571547652b82fe, 0x40571547652b82fe
ExSse2ExpLn2Over64High:
    .quad 0x3f862e42fefa0000, 0x3f862e42fefa0000
ExSse2ExpLn2Over64Low:
    .quad 0x3d1cf79abc9e3b3a, 0x3d1cf79abc9e3b3a
ExSse2ExpPolynomialHigh:
    .quad 0x3f811074b1d108e5, 0x3fc555555566a45a
ExSse2ExpPolynomialLow:
    .quad 0x3fa5555726eced80, 0x3fdfffffffffe17b
ExSse2ExpTwoToJOver64:
    .quad 0x0000000000000000, 0x0000000000000000
    .quad 0x3cad7bbf0e03754d, 0x00002c9a3e778060
    .quad 0x3c8cd2523567f613, 0x000059b0d3158574
    .quad 0x3c60f74e61e6c861, 0x0000874518759bc8
    .quad 0x3c979aa65d837b6c, 0x0000b5586cf9890f
    .quad 0x3c3ebe3d702f9cd1, 0x0000e3ec32d3d1a2
    .quad 0x3ca3516e1e63bcd8, 0x00011301d0125b50
    .quad 0x3ca4c55426f0387b, 0x0001429aaea92ddf
    .quad 0x3ca9515362523fb6, 0x000172b83c7d517a
    .quad 0x3c8b898c3f1353bf, 0x0001a35beb6fcb75
    .quad 0x3c9aecf73e3a2f5f, 0x0001d4873168b9aa
    .quad 0x3c8a6f4144a6c38d, 0x0002063b88628cd6
    .quad 0x3c968efde3a8a894, 0x0002387a6e756238
    .quad 0x3c80472b981fe7f2, 0x00026b4565e27cdd
    .quad 0x3c82f7e16d09ab31, 0x00029e9df51fdee1
    .quad 0x3c8b3782720c0ab3, 0x0002d285a6e4030b
    .quad 0x3c834d754db0abb6, 0x000306fe0a31b715
    .quad 0x3c8fdd395dd3f84a, 0x00033c08b26416ff
    .quad 0x3ca12f8ccc187d29, 0x000371a7373aa9ca
    .quad 0x3ca7d229738b5e8b, 0x0003a7db34e59ff6
    .quad 0x3c859f48a72a4c6d, 0x0003dea64c123422
    .quad 0x3ca8b846259d9205, 0x0004160a21f72e29
    .quad 0x3c4363ed60c2ac12, 0x00044e086061892d
    .quad 0x3c6ecce1daa10379, 0x000486a2b5c13cd0
    .quad 0x3c7690cebb7aafb0, 0x0004bfdad5362a27
    .quad 0x3ca083cc9b282a09, 0x0004f9b2769d2ca6
    .quad 0x3ca509b0c1aae707, 0x0005342b569d4f81
    .quad 0x3c93350518fdd78e, 0x00056f4736b527da
    .quad 0x3c9063e1e21c5409, 0x0005ab07dd485429
    .quad 0x3c9432e62b64c035, 0x0005e76f15ad2148
    .quad 0x3ca0128499f08c0a, 0x0006247eb03a5584
    .quad 0x3c99f0870073dc06, 0x0006623882552224
    .quad 0x3c998d4d0da05571, 0x0006a09e667f3bcc
    .quad 0x3ca52bb986ce4786, 0x0006dfb23c651a2e
    .quad 0x3ca32092206f0dab, 0x00071f75e8ec5f73
    .quad 0x3ca061228e17a7a6, 0x00075feb564267c8
    .quad 0x3ca244ac461e9f86, 0x0007a11473eb0186
    .quad 0x3c65ebe1abd66c55, 0x0007e2f336cf4e62
    .quad 0x3c96fe9fbbff67d0, 0x00082589994cce12
    .quad 0x3c951f1414c801df, 0x000868d99b4492ec
    .quad 0x3c8db72fc1f0eab4, 0x0008ace5422aa0db
    .quad 0x3c7bf68359f35f44, 0x0008f1ae99157736
    .quad 0x3ca360ba9c06283c, 0x00093737b0cdc5e4
    .quad 0x3c95e8d120f962aa, 0x00097d829fde4e4f
    .quad 0x3c71affc2b91ce27, 0x0009c49182a3f090
    .quad 0x3c9b6d34589a2ebd, 0x000a0c667b5de564
    .quad 0x3c95277c9ab89880, 0x000a5503b23e255c
    .quad 0x3c8469846e735ab3, 0x000a9e6b5579fdbf
    .quad 0x3c8c1a7792cb3387, 0x000ae89f995ad3ad
    .quad 0x3ca22466dc2d1d96, 0x000b33a2b84f15fa
    .quad 0x3ca1112eb19505ae, 0x000b7f76f2fb5e46
    .quad 0x3c74ffd70a5fddcd, 0x000bcc1e904bc1d2
    .quad 0x3c736eae30af0cb3, 0x000c199bdd85529c
    .quad 0x3c84e08fd10959ac, 0x000c67f12e57d14b
    .quad 0x3c676b2c6c921968, 0x000cb720dcef9069
    .quad 0x3c93700936df99b3, 0x000d072d4a07897b
    .quad 0x3c74a385a63d07a7, 0x000d5818dcfba487
    .quad 0x3c8e5a50d5c192ac, 0x000da9e603db3285
    .quad 0x3c98bb731c4a9792, 0x000dfc97337b9b5e
    .quad 0x3c74b604603a88d3, 0x000e502ee78b3ff6
    .quad 0x3c916f2792094926, 0x000ea4afa2a490d9
    .quad 0x3c8ec3bc41aa2008, 0x000efa1bee615a27
    .quad 0x3c8a64a931d185ee, 0x000f50765b6e4540
    .quad 0x3c77893b4d91cd9d, 0x000fa7c1819e90d8
ExSse2ExpOne:
    .quad 0x3ff0000000000000, 0x0010000000000000
    .quad 0x40862e42fefa39ef, 0x0c086232bdd70000
ExSse2ExpPositiveInfinity:
    .quad 0x7ff0000000000000
ExSse2ExpZero:
    .quad 0x0000000000000000
ExSse2ExpLargest:
    .quad 0x7fefffffffffffff
ExSse2ExpSmallestNormal:
    .quad 0x0010000000000000

/* log: the mantissa mask, the index-rounding addend, the mask of the */
/* mantissa's top bits, ln2 (high, low), the mask pairs for x = 1, 1, 0, 2^52, */
/* -inf, +inf, the polynomial (three pairs), then the 65 reciprocals r_j (both */
/* halves) and the 65 values log(1/r_j) (high, low). */
    .p2align 4
ExSse2LogData:
ExSse2LogMantissaMask:
    .quad 0x000fffffffffffff, 0x000fffffffffffff
ExSse2LogIndexRounding:
    .quad 0x428ffffffffff80f, 0x428ffffffffff80f    /* rounds the mantissa to the table index */
ExSse2LogTopBitsMask:
    .quad 0x7fffffffffe00000, 0x7fffffffffe00000
ExSse2LogLn2:
    .quad 0x3fe62e42fefa3800, 0x3d2ef35793c76730
ExSse2LogExactOneMask:
    .quad 0x0000000000000000, 0xffffffffffffffff
    .quad 0xffffffffffffffff, 0x0000000000000000
ExSse2LogOnePair:
    .quad 0x3ff0000000000000, 0x3ff0000000000000
ExSse2LogZeroPair:
    .quad 0x0000000000000000, 0x0000000000000000
ExSse2LogTwoTo52:
    .quad 0x4330000000000000, 0x4330000000000000
ExSse2LogNegativeInfinity:
    .quad 0xfff0000000000000
ExSse2LogPositiveInfinity:
    .quad 0x7ff0000000000000
    .quad 0x7ff0000000000001, 0x7ff0000000000001
ExSse2LogPolynomial:
    .quad 0x3fc24998090dc555, 0xbfcfffffff201e13
    .quad 0xbfc555c54dd57d75, 0x3fd55555555555a7
    .quad 0x3fc9999998867a53, 0xbfe000000000001c
ExSse2LogReciprocals:
    .quad 0x3ff0000000000000, 0x3ff0000000000000
    .quad 0x3fef820000000000, 0x3fef820000000000
    .quad 0x3fef080000000000, 0x3fef080000000000
    .quad 0x3fee920000000000, 0x3fee920000000000
    .quad 0x3fee1e0000000000, 0x3fee1e0000000000
    .quad 0x3fedae0000000000, 0x3fedae0000000000
    .quad 0x3fed420000000000, 0x3fed420000000000
    .quad 0x3fecd80000000000, 0x3fecd80000000000
    .quad 0x3fec720000000000, 0x3fec720000000000
    .quad 0x3fec0e0000000000, 0x3fec0e0000000000
    .quad 0x3febac0000000000, 0x3febac0000000000
    .quad 0x3feb4e0000000000, 0x3feb4e0000000000
    .quad 0x3feaf20000000000, 0x3feaf20000000000
    .quad 0x3fea980000000000, 0x3fea980000000000
    .quad 0x3fea420000000000, 0x3fea420000000000
    .quad 0x3fe9ec0000000000, 0x3fe9ec0000000000
    .quad 0x3fe99a0000000000, 0x3fe99a0000000000
    .quad 0x3fe9480000000000, 0x3fe9480000000000
    .quad 0x3fe8fa0000000000, 0x3fe8fa0000000000
    .quad 0x3fe8ac0000000000, 0x3fe8ac0000000000
    .quad 0x3fe8620000000000, 0x3fe8620000000000
    .quad 0x3fe8180000000000, 0x3fe8180000000000
    .quad 0x3fe7d00000000000, 0x3fe7d00000000000
    .quad 0x3fe78a0000000000, 0x3fe78a0000000000
    .quad 0x3fe7460000000000, 0x3fe7460000000000
    .quad 0x3fe7020000000000, 0x3fe7020000000000
    .quad 0x3fe6c20000000000, 0x3fe6c20000000000
    .quad 0x3fe6820000000000, 0x3fe6820000000000
    .quad 0x3fe6420000000000, 0x3fe6420000000000
    .quad 0x3fe6060000000000, 0x3fe6060000000000
    .quad 0x3fe5ca0000000000, 0x3fe5ca0000000000
    .quad 0x3fe58e0000000000, 0x3fe58e0000000000
    .quad 0x3fe5560000000000, 0x3fe5560000000000
    .quad 0x3fe51e0000000000, 0x3fe51e0000000000
    .quad 0x3fe4e60000000000, 0x3fe4e60000000000
    .quad 0x3fe4b00000000000, 0x3fe4b00000000000
    .quad 0x3fe47a0000000000, 0x3fe47a0000000000
    .quad 0x3fe4460000000000, 0x3fe4460000000000
    .quad 0x3fe4140000000000, 0x3fe4140000000000
    .quad 0x3fe3e20000000000, 0x3fe3e20000000000
    .quad 0x3fe3b20000000000, 0x3fe3b20000000000
    .quad 0x3fe3820000000000, 0x3fe3820000000000
    .quad 0x3fe3520000000000, 0x3fe3520000000000
    .quad 0x3fe3240000000000, 0x3fe3240000000000
    .quad 0x3fe2f60000000000, 0x3fe2f60000000000
    .quad 0x3fe2ca0000000000, 0x3fe2ca0000000000
    .quad 0x3fe29e0000000000, 0x3fe29e0000000000
    .quad 0x3fe2740000000000, 0x3fe2740000000000
    .quad 0x3fe24a0000000000, 0x3fe24a0000000000
    .quad 0x3fe2200000000000, 0x3fe2200000000000
    .quad 0x3fe1f80000000000, 0x3fe1f80000000000
    .quad 0x3fe1d00000000000, 0x3fe1d00000000000
    .quad 0x3fe1a80000000000, 0x3fe1a80000000000
    .quad 0x3fe1820000000000, 0x3fe1820000000000
    .quad 0x3fe15c0000000000, 0x3fe15c0000000000
    .quad 0x3fe1360000000000, 0x3fe1360000000000
    .quad 0x3fe1120000000000, 0x3fe1120000000000
    .quad 0x3fe0ec0000000000, 0x3fe0ec0000000000
    .quad 0x3fe0ca0000000000, 0x3fe0ca0000000000
    .quad 0x3fe0a60000000000, 0x3fe0a60000000000
    .quad 0x3fe0840000000000, 0x3fe0840000000000
    .quad 0x3fe0620000000000, 0x3fe0620000000000
    .quad 0x3fe0420000000000, 0x3fe0420000000000
    .quad 0x3fe0200000000000, 0x3fe0200000000000
    .quad 0x3fe0000000000000, 0x3fe0000000000000
ExSse2LogTableLogarithms:
    .quad 0x0000000000000000, 0x0000000000000000
    .quad 0x3f8fbea8b13c0000, 0x3cdec927b17e4e13
    .quad 0x3f9f7a9b16780000, 0x3d242ad9271be7d7
    .quad 0x3fa766d923c20000, 0x3d1ff0a82f1c24c1
    .quad 0x3faf0c30c1114000, 0x3d31a88653ba4140
    .quad 0x3fb345179b63c000, 0x3d3d4203d36150d0
    .quad 0x3fb6ef528c056000, 0x3d24573a51306a44
    .quad 0x3fba956d3ecac000, 0x3d3e63794c02c4af
    .quad 0x3fbe2507702ae000, 0x3d303b433fd6eedc
    .quad 0x3fc0d79e7cd48000, 0x3d3cb422847849e4
    .quad 0x3fc299d30c606000, 0x3d3d4d0079dc08d9
    .quad 0x3fc44f8b726f8000, 0x3d3df6a4432b9bb4
    .quad 0x3fc601b076e7a000, 0x3d3152d7d4dfc8e5
    .quad 0x3fc7b00916515000, 0x3d146280d3e606a3
    .quad 0x3fc9509aa0044000, 0x3d3f1e675b4d35c6
    .quad 0x3fcaf6895610d000, 0x3d375bebba042b64
    .quad 0x3fcc8df7cb9a8000, 0x3d3eee42f58e1e6e
    .quad 0x3fce2a877a6b2000, 0x3d3823817787081a
    .quad 0x3fcfb7d86eee3000, 0x3d371fcf1923fb43
    .quad 0x3fd0a504e97bb000, 0x3d303094e6690c44
    .quad 0x3fd1661caecb9800, 0x3d2d1c000c076a8b
    .quad 0x3fd22981fbef7800, 0x3d17af7a7da9fc99
    .quad 0x3fd2e9e2bce12000, 0x3d24300c128d1dc2
    .quad 0x3fd3a71c56bb4800, 0x3d08c46fb5a88483
    .quad 0x3fd4610bc29c5800, 0x3d385f4d833bcdc7
    .quad 0x3fd51d1d93104000, 0x3d35b0faa20d9c8e
    .quad 0x3fd5d01dc49ff000, 0x3d2740ab8cfa5ed3
    .quad 0x3fd68518244cf800, 0x3d28722ff88bf119
    .quad 0x3fd73c1800dc0800, 0x3d3320dbf75476c0
    .quad 0x3fd7e9883fa49800, 0x3d3faff96743f289
    .quad 0x3fd898d38a893000, 0x3d31f666071e2f57
    .quad 0x3fd94a0428036000, 0x3d30e7bcb08c6b44
    .quad 0x3fd9f123f4bf6800, 0x3d36892015f2401f
    .quad 0x3fda99fcabdb8000, 0x3d11e89c5f87a311
    .quad 0x3fdb44977c148800, 0x3d3c6a343fb526db
    .quad 0x3fdbeacd9e271800, 0x3d268a6edb879b51
    .quad 0x3fdc92b7d6bb0800, 0x3d10fe9fff876cc2
    .quad 0x3fdd360e90c38000, 0x3d342cdb58440fd6
    .quad 0x3fddd4aa04e1c000, 0x3d32d8512df01afd
    .quad 0x3fde74d262788800, 0x3cfeb945ed9457bc
    .quad 0x3fdf100f6c2eb000, 0x3d2cce779d37f3d8
    .quad 0x3fdfacc89c9a9800, 0x3d163e0d100ec76c
    .quad 0x3fe02582a5c9d000, 0x3d222c6c4e98e18c
    .quad 0x3fe0720e5c40dc00, 0x3d38e27400b03fbe
    .quad 0x3fe0bf52e7353800, 0x3d19b5899cd387d3
    .quad 0x3fe109eb9e2e4c00, 0x3d12da67293e0be7
    .quad 0x3fe15533d3b8d400, 0x3d3d981ca8b0d3c3
    .quad 0x3fe19db6ba0ba400, 0x3d2b675885a4a268
    .quad 0x3fe1e6df676ff800, 0x3d1a58ba81b983aa
    .quad 0x3fe230b0d8bebc00, 0x3d12fc066e48667b
    .quad 0x3fe2779e1ec93c00, 0x3d36523373359b79
    .quad 0x3fe2bf29f9841c00, 0x3cfd8a3861d3b7ec
    .quad 0x3fe30757344f0c00, 0x3d309be85662f034
    .quad 0x3fe34c80a8958000, 0x3d1d4093fcac34bd
    .quad 0x3fe39240dde5cc00, 0x3d3493dbeab758b3
    .quad 0x3fe3d89a6b1a5400, 0x3d28c7cd5fa81e3e
    .quad 0x3fe41bcff4860000, 0x3d076fd6b90e2a84
    .quad 0x3fe4635bcf40dc00, 0x3d2ce8d5d412caad
    .quad 0x3fe4a3e862342400, 0x3d224fa993f78464
    .quad 0x3fe4e8d015786c00, 0x3d38b1c0d0303623
    .quad 0x3fe52a6d269bc400, 0x3d30022268f689c9
    .quad 0x3fe56c91d71cf800, 0x3ce07bafd1366e9e
    .quad 0x3fe5ab505b390400, 0x3cd5627af66563fa
    .quad 0x3fe5ee82aa241800, 0x3d2202380cda46be
    .quad 0x3fe62e42fefa3800, 0x3d2ef35793c76730

/* log10: the mantissa mask, 0.43359375 (log10(e) to a few bits), the */
/* index-rounding addend, the mask of the mantissa's top bits, log10(2) (high, */
/* low), the mask pairs for x = 1, 1, 0, 2^52, -inf, +inf, the polynomial */
/* (three pairs and a last coefficient), then the 65 values log10(1/r_j) (high, */
/* low) and the 65 scaled reciprocals 0.43359375*r_j (both halves). */
    .p2align 4
ExSse2Log10Data:
ExSse2Log10MantissaMask:
    .quad 0x000fffffffffffff, 0x000fffffffffffff
ExSse2Log10Log10EShort:
    .quad 0x3fdbc00000000000, 0x3fdbc00000000000    /* log10(e) to 8 bits */
ExSse2Log10IndexRounding:
    .quad 0x428ffffffffff810, 0x428ffffffffff810
ExSse2Log10TopBitsMask:
    .quad 0x7fffffff80000000, 0x7fffffff80000000
ExSse2Log10Log10Of2:
    .quad 0x3fd34413509f7800, 0x3d1fef311f12b358
ExSse2Log10ExactOneMask:
    .quad 0x0000000000000000, 0xffffffffffffffff
    .quad 0xffffffffffffffff, 0x0000000000000000
ExSse2Log10OnePair:
    .quad 0x3ff0000000000000, 0x3ff0000000000000
ExSse2Log10ZeroPair:
    .quad 0x0000000000000000, 0x0000000000000000
ExSse2Log10TwoTo52:
    .quad 0x4330000000000000, 0x4330000000000000
ExSse2Log10NegativeInfinity:
    .quad 0xfff0000000000000
ExSse2Log10PositiveInfinity:
    .quad 0x7ff0000000000000
    .quad 0x7ff0000000000001, 0x7ff0000000000001
ExSse2Log10Polynomial:
    .quad 0x40358914c697cef9, 0xc00893096429813d
    .quad 0xc025c9806a358455, 0x3ffc6a02dc9635d2
    .quad 0x4016ab9f7e1899f7, 0xbff27af2dc77b135
ExSse2Log10PolynomialLast:
    .quad 0x3f5a7a6cbf2e4108, 0x0000000000000000
ExSse2Log10TableLogarithms:
    .quad 0x0000000000000000, 0x0000000000000000
    .quad 0x3f7c03a80ae40000, 0x3d3e05382d51f71b
    .quad 0x3f8b579db6de0000, 0x3d386b09fefb3005
    .quad 0x3f9470aede968000, 0x3d39fc780c91e11d
    .quad 0x3f9ada2e8e3e0000, 0x3d351bd19e6e701a
    .quad 0x3fa0add8f759c000, 0x3d1b2a51090000a1
    .quad 0x3fa3faf7c6630000, 0x3d083662f181f53f
    .quad 0x3fa7171e59efc000, 0x3d16bd1a3fcf54db
    .quad 0x3faa3e9002c70000, 0x3d21d257c8d0d386
    .quad 0x3fad32332dc34000, 0x3d1b7adbf8d9441f
    .quad 0x3fb0281170d6a000, 0x3d1bf38b28af5076
    .quad 0x3fb19c1fecf16000, 0x3d3ee03f1e5355d4
    .quad 0x3fb3151bfd65c000, 0x3d37e280048c6795
    .quad 0x3fb4932780c56000, 0x3d2fc4accd62a5f3
    .quad 0x3fb605735ee98000, 0x3d17c3cf23a17d9f
    .quad 0x3fb76b778d4aa000, 0x3d1c03e812a06e7a
    .quad 0x3fb8d60b4ee4c000, 0x3d3900e5cc4e4c82
    .quad 0x3fba33b422244000, 0x3d36f17034675735
    .quad 0x3fbb95b654a78000, 0x3d290e5e24764ec7
    .quad 0x3fbcea2602e9e000, 0x3cebd129822ecbcb
    .quad 0x3fbe42b4c16ca000, 0x3d25e50ff38d4de9
    .quad 0x3fbf8d05b16a6000, 0x3d2a8ea5a2b777a7
    .quad 0x3fc06d9bc53c2000, 0x3d32818deee1fa45
    .quad 0x3fc10d3eacde0000, 0x3d1e8a45cb83f0ae
    .quad 0x3fc1b83f1574d000, 0x3d010b19f193ffd4
    .quad 0x3fc251fe054fd000, 0x3cfeac09402877c0
    .quad 0x3fc2f7301cf4e000, 0x3d30f5c70d1a6341
    .quad 0x3fc394700f795000, 0x3d1fe93f791a7264
    .quad 0x3fc4297453b4a000, 0x3d3ece09c5bc4b34
    .quad 0x3fc4ca24fafec000, 0x3d2e204342e66851
    .quad 0x3fc5627512093000, 0x3d30dfecb3aa172d
    .quad 0x3fc5f21a1af60000, 0x3d3fef1b2d3e6113
    .quad 0x3fc68da216900000, 0x3ced942cfc9699d0
    .quad 0x3fc720586c280000, 0x3d3d20a8624054cd
    .quad 0x3fc7b495ff1c5000, 0x3d25012c689133c5
    .quad 0x3fc83fa266cea000, 0x3d20c6c18687239f
    .quad 0x3fc8cc0e0c56f000, 0x3d36e3b4a1cfa0df
    .quad 0x3fc959dfefe7d000, 0x3d2420027affe0e5
    .quad 0x3fc9e91f47d2c000, 0x3d35330e6cf22420
    .quad 0x3fca6ea48b034000, 0x3d33ebacb92b5b7f
    .quad 0x3fcb00b7c552f000, 0x3d3df4694c64aa73
    .quad 0x3fcb88e67cf97000, 0x3d32ff232278a072
    .quad 0x3fcc06e3ba2e4000, 0x3d32cb15cd55bd7c
    .quad 0x3fcc919dd46c0000, 0x3d0eb64694e6ac72
    .quad 0x3fcd11fb61139000, 0x3d1a34db91ae960b
    .quad 0x3fcd9f59abfd1000, 0x3d207b23bcd76c73
    .quad 0x3fce163d527e6000, 0x3d319d69f22e93e4
    .quad 0x3fce9a2cdc02a000, 0x3d20ebf59081f187
    .quad 0x3fcf1f5876949000, 0x3d07afebea179000
    .quad 0x3fcf99801fdb7000, 0x3d22737df7f29668
    .quad 0x3fd00a5b4509d000, 0x3d1f6b5b2353257f
    .quad 0x3fd0488037fbe800, 0x3d1b6a93b9b912c6
    .quad 0x3fd087315621a800, 0x3d3261da7dbff3ae
    .quad 0x3fd0c6711d6ab800, 0x3d35e94a8d30c132
    .quad 0x3fd0ffd9cdd2a800, 0x3d16350ef6f19d80
    .quad 0x3fd1402fbec27800, 0x3d313c204222ba8b
    .quad 0x3fd17a9719699000, 0x3d21f279212d5c99
    .quad 0x3fd1b57a30ac5800, 0x3d3dcf3e62ff847e
    .quad 0x3fd1f0db153ab800, 0x3d27582e230c0edf
    .quad 0x3fd2260e4f424800, 0x3d157e1028a41ff9
    .quad 0x3fd26262a6117800, 0x3d12b01a2e0c1912
    .quad 0x3fd29871c043d800, 0x3d2b3969ac9e3779
    .quad 0x3fd2d5c1760b8000, 0x3d3aeadebe0f08bf
    .quad 0x3fd30cb3a7bb3000, 0x3d38929919b6d832
    .quad 0x3fd34413509f7800, 0x3d1fef311f12b358
ExSse2Log10Reciprocals:
    .quad 0x3fdbc00000000000, 0x3fdbc00000000000
    .quad 0x3fdb510000000000, 0x3fdb510000000000
    .quad 0x3fdae8f000000000, 0x3fdae8f000000000
    .quad 0x3fda80e000000000, 0x3fda80e000000000
    .quad 0x3fda1fc000000000, 0x3fda1fc000000000
    .quad 0x3fd9bea000000000, 0x3fd9bea000000000
    .quad 0x3fd95d8000000000, 0x3fd95d8000000000
    .quad 0x3fd9035000000000, 0x3fd9035000000000
    .quad 0x3fd8a92000000000, 0x3fd8a92000000000
    .quad 0x3fd855e000000000, 0x3fd855e000000000
    .quad 0x3fd7ff2800000000, 0x3fd7ff2800000000
    .quad 0x3fd7af6000000000, 0x3fd7af6000000000
    .quad 0x3fd75f9800000000, 0x3fd75f9800000000
    .quad 0x3fd70fd000000000, 0x3fd70fd000000000
    .quad 0x3fd6c38000000000, 0x3fd6c38000000000
    .quad 0x3fd67aa800000000, 0x3fd67aa800000000
    .quad 0x3fd631d000000000, 0x3fd631d000000000
    .quad 0x3fd5ec7000000000, 0x3fd5ec7000000000
    .quad 0x3fd5a71000000000, 0x3fd5a71000000000
    .quad 0x3fd5652800000000, 0x3fd5652800000000
    .quad 0x3fd5234000000000, 0x3fd5234000000000
    .quad 0x3fd4e4d000000000, 0x3fd4e4d000000000
    .quad 0x3fd4a66000000000, 0x3fd4a66000000000
    .quad 0x3fd46b6800000000, 0x3fd46b6800000000
    .quad 0x3fd42cf800000000, 0x3fd42cf800000000
    .quad 0x3fd3f57800000000, 0x3fd3f57800000000
    .quad 0x3fd3ba8000000000, 0x3fd3ba8000000000
    .quad 0x3fd3830000000000, 0x3fd3830000000000
    .quad 0x3fd34ef800000000, 0x3fd34ef800000000
    .quad 0x3fd3177800000000, 0x3fd3177800000000
    .quad 0x3fd2e37000000000, 0x3fd2e37000000000
    .quad 0x3fd2b2e000000000, 0x3fd2b2e000000000
    .quad 0x3fd27ed800000000, 0x3fd27ed800000000
    .quad 0x3fd24e4800000000, 0x3fd24e4800000000
    .quad 0x3fd21db800000000, 0x3fd21db800000000
    .quad 0x3fd1f0a000000000, 0x3fd1f0a000000000
    .quad 0x3fd1c38800000000, 0x3fd1c38800000000
    .quad 0x3fd1967000000000, 0x3fd1967000000000
    .quad 0x3fd1695800000000, 0x3fd1695800000000
    .quad 0x3fd13fb800000000, 0x3fd13fb800000000
    .quad 0x3fd112a000000000, 0x3fd112a000000000
    .quad 0x3fd0e90000000000, 0x3fd0e90000000000
    .quad 0x3fd0c2d800000000, 0x3fd0c2d800000000
    .quad 0x3fd0993800000000, 0x3fd0993800000000
    .quad 0x3fd0731000000000, 0x3fd0731000000000
    .quad 0x3fd0497000000000, 0x3fd0497000000000
    .quad 0x3fd026c000000000, 0x3fd026c000000000
    .quad 0x3fd0009800000000, 0x3fd0009800000000
    .quad 0x3fcfb4e000000000, 0x3fcfb4e000000000
    .quad 0x3fcf6f8000000000, 0x3fcf6f8000000000
    .quad 0x3fcf2a2000000000, 0x3fcf2a2000000000
    .quad 0x3fcee4c000000000, 0x3fcee4c000000000
    .quad 0x3fce9f6000000000, 0x3fce9f6000000000
    .quad 0x3fce5a0000000000, 0x3fce5a0000000000
    .quad 0x3fce1b9000000000, 0x3fce1b9000000000
    .quad 0x3fcdd63000000000, 0x3fcdd63000000000
    .quad 0x3fcd97c000000000, 0x3fcd97c000000000
    .quad 0x3fcd595000000000, 0x3fcd595000000000
    .quad 0x3fcd1ae000000000, 0x3fcd1ae000000000
    .quad 0x3fcce36000000000, 0x3fcce36000000000
    .quad 0x3fcca4f000000000, 0x3fcca4f000000000
    .quad 0x3fcc6d7000000000, 0x3fcc6d7000000000
    .quad 0x3fcc2f0000000000, 0x3fcc2f0000000000
    .quad 0x3fcbf78000000000, 0x3fcbf78000000000
    .quad 0x3fcbc00000000000, 0x3fcbc00000000000

/* pow: table 1 (129 first-stage reciprocals), table 2 (log2 of their inverses, */
/* high and low), table 3 (second-stage reciprocals), table 4 (their */
/* logarithms), table 5 (third-stage reciprocals times 1/ln2), table 6 (their */
/* logarithms), the log polynomial (two pairs), table 7 (2^(j/128), high and */
/* low, 128 entries), then 1.5*2^52, the mantissa and absolute-value masks, 1, */
/* the exp2 polynomial (two pairs), ln2, the 27-bit split mask, -1/ln2 (high */
/* part), a NaN pattern, +inf, -inf, -0, DBL_MIN and the default NaN. */
    .p2align 4
ExSse2PowData:
ExSse2PowReciprocals1:
    .quad 0x3ff0000000000000, 0x3fefc08000000000
    .quad 0x3fef820000000000, 0x3fef448000000000
    .quad 0x3fef07c000000000, 0x3feecc0000000000
    .quad 0x3fee914000000000, 0x3fee574000000000
    .quad 0x3fee1e0000000000, 0x3fede5c000000000
    .quad 0x3fedae8000000000, 0x3fed77c000000000
    .quad 0x3fed41c000000000, 0x3fed0cc000000000
    .quad 0x3fecd84000000000, 0x3feca4c000000000
    .quad 0x3fec71c000000000, 0x3fec3f8000000000
    .quad 0x3fec0e0000000000, 0x3febdd4000000000
    .quad 0x3febad0000000000, 0x3feb7d8000000000
    .quad 0x3feb4e8000000000, 0x3feb204000000000
    .quad 0x3feaf28000000000, 0x3feac58000000000
    .quad 0x3fea990000000000, 0x3fea6d0000000000
    .quad 0x3fea41c000000000, 0x3fea16c000000000
    .quad 0x3fe9ec8000000000, 0x3fe9c2c000000000
    .quad 0x3fe9998000000000, 0x3fe9710000000000
    .quad 0x3fe948c000000000, 0x3fe9210000000000
    .quad 0x3fe8f9c000000000, 0x3fe8d30000000000
    .quad 0x3fe8acc000000000, 0x3fe8870000000000
    .quad 0x3fe8618000000000, 0x3fe83c8000000000
    .quad 0x3fe8180000000000, 0x3fe7f40000000000
    .quad 0x3fe7d04000000000, 0x3fe7ad4000000000
    .quad 0x3fe78a4000000000, 0x3fe767c000000000
    .quad 0x3fe745c000000000, 0x3fe7244000000000
    .quad 0x3fe7030000000000, 0x3fe6e20000000000
    .quad 0x3fe6c18000000000, 0x3fe6a14000000000
    .quad 0x3fe6818000000000, 0x3fe6620000000000
    .quad 0x3fe642c000000000, 0x3fe6240000000000
    .quad 0x3fe6058000000000, 0x3fe5e74000000000
    .quad 0x3fe5c98000000000, 0x3fe5ac0000000000
    .quad 0x3fe58ec000000000, 0x3fe5720000000000
    .quad 0x3fe5554000000000, 0x3fe5390000000000
    .quad 0x3fe51d0000000000, 0x3fe5014000000000
    .quad 0x3fe4e60000000000, 0x3fe4cac000000000
    .quad 0x3fe4afc000000000, 0x3fe4954000000000
    .quad 0x3fe47b0000000000, 0x3fe460c000000000
    .quad 0x3fe4470000000000, 0x3fe42d8000000000
    .quad 0x3fe4140000000000, 0x3fe3fb0000000000
    .quad 0x3fe3e24000000000, 0x3fe3c98000000000
    .quad 0x3fe3b14000000000, 0x3fe3990000000000
    .quad 0x3fe3814000000000, 0x3fe3698000000000
    .quad 0x3fe3520000000000, 0x3fe33b0000000000
    .quad 0x3fe3240000000000, 0x3fe30d0000000000
    .quad 0x3fe2f68000000000, 0x3fe2e04000000000
    .quad 0x3fe2ca0000000000, 0x3fe2b40000000000
    .quad 0x3fe29e4000000000, 0x3fe288c000000000
    .quad 0x3fe2734000000000, 0x3fe25e4000000000
    .quad 0x3fe2494000000000, 0x3fe2344000000000
    .quad 0x3fe21fc000000000, 0x3fe20b4000000000
    .quad 0x3fe1f70000000000, 0x3fe1e30000000000
    .quad 0x3fe1cf0000000000, 0x3fe1bb4000000000
    .quad 0x3fe1a7c000000000, 0x3fe1944000000000
    .quad 0x3fe1810000000000, 0x3fe16e0000000000
    .quad 0x3fe15b0000000000, 0x3fe1484000000000
    .quad 0x3fe135c000000000, 0x3fe1234000000000
    .quad 0x3fe1110000000000, 0x3fe0ff0000000000
    .quad 0x3fe0ed0000000000, 0x3fe0db4000000000
    .quad 0x3fe0c98000000000, 0x3fe0b80000000000
    .quad 0x3fe0a68000000000, 0x3fe0954000000000
    .quad 0x3fe0844000000000, 0x3fe0734000000000
    .quad 0x3fe0624000000000, 0x3fe0518000000000
    .quad 0x3fe0410000000000, 0x3fe0308000000000
    .quad 0x3fe0204000000000, 0x3fe0100000000000
    .quad 0x3fe0000000000000, 0x0000000000000000
ExSse2PowLogarithms1:
    .quad 0x0000000000000000, 0x0000000000000000
    .quad 0x3f86fdf461d20000, 0x3d3c9efc46d9f6f7
    .quad 0x3f96e625317a0000, 0x3d453f0e645614db
    .quad 0x3fa11a6297920000, 0x3d4d925cd7d436d6
    .quad 0x3fa6bb01a01f0000, 0x3d3c995e7439db70
    .quad 0x3fac4eb3635c8000, 0x3d4a8192bdcad609
    .quad 0x3fb0ea8b80338000, 0x3d4e1797942f1be5
    .quad 0x3fb3a9f062a90000, 0x3d3011ef2e155a44
    .quad 0x3fb665684ff80000, 0x3d3084f28da93faf
    .quad 0x3fb919bc335d0000, 0x3d246082ed03fe7f
    .quad 0x3fbbc6b9d7c04000, 0x3d45b7e842652658
    .quad 0x3fbe7272e1dc8000, 0x3d4a2ea92333a25c
    .quad 0x3fc08cd7820ec000, 0x3d3543c511b40206
    .quad 0x3fc1dc8f3a33c000, 0x3d45598cab6d744c
    .quad 0x3fc32b7a27af4000, 0x3d07aba1fd6522b1
    .quad 0x3fc476564c740000, 0x3d4dc39f249b8f70
    .quad 0x3fc5c04864906000, 0x3d28c5d47e5f3668
    .quad 0x3fc707a4ef786000, 0x3d4f86ea591de6f8
    .quad 0x3fc84c59fac38000, 0x3d435cd351b14a77
    .quad 0x3fc98e556aacc000, 0x3d341c88d156ee10
    .quad 0x3fcacf30032be000, 0x3d2e3733debf9165
    .quad 0x3fcc0d3213ae6000, 0x3d4b15bcb18be2ed
    .quad 0x3fcd49f9d6d66000, 0x3d30b557c2a12d29
    .quad 0x3fce83c98a2d0000, 0x3d442af5d10d18f2
    .quad 0x3fcfbc44e396e000, 0x3d47b3f928665437
    .quad 0x3fd078d40936e000, 0x3d38f1f608125902
    .quad 0x3fd112ce25b29000, 0x3d3c851c0f45bae5
    .quad 0x3fd1ac0b77e3f000, 0x3d3f97100b047ea3
    .quad 0x3fd243a590d2b000, 0x3d3c9b75e8e9d45d
    .quad 0x3fd2db57ad935000, 0x3cf934f5238ac23e
    .quad 0x3fd37158be940000, 0x3d4a16d142e3f4de
    .quad 0x3fd40684445fb000, 0x3d469ba14bfbfc6d
    .quad 0x3fd49ad4a118d000, 0x3d45cd377302cca5
    .quad 0x3fd52d5be2114000, 0x3d3a83640f883e4b
    .quad 0x3fd5bfe367828000, 0x3d49755c3dea7d5a
    .quad 0x3fd6517e94738000, 0x3d4e8a28223a67c4
    .quad 0x3fd6e22792ef1000, 0x3d314f240e7e9039
    .quad 0x3fd771d87fd10000, 0x3d258aaf31d36edb
    .quad 0x3fd8008b6b297000, 0x3d1605b88ccad976
    .quad 0x3fd88e3a58a56000, 0x3d2097ff572e71df
    .quad 0x3fd91bd19e695000, 0x3d4dbb3ee4f6c667
    .quad 0x3fd9a85babbe1000, 0x3d4d889a0a61b2d6
    .quad 0x3fda33d25fcb1000, 0x3d4f5875d92c8dd6
    .quad 0x3fdabe2f8ec96000, 0x3d3c773190e2cc83
    .quad 0x3fdb4865273ed000, 0x3d4ab54a099e1f60
    .quad 0x3fdbd07e0e781000, 0x3d268ac21c0dcf20
    .quad 0x3fdc5960ba6e1000, 0x3d43b4bd96cb81fe
    .quad 0x3fdce1168b913000, 0x3d2fada3055d19e2
    .quad 0x3fdd679920231000, 0x3d18ed5096e87504
    .quad 0x3fddece20dffc000, 0x3d43e26c2ced8aaa
    .quad 0x3fde71ebad35f000, 0x3d011609e08e95e1
    .quad 0x3fdef6b3d3444000, 0x3d40b35b2d1614fa
    .quad 0x3fdf7a349e747000, 0x3d4a6e7081d99120
    .quad 0x3fdffd6c9e8cc000, 0x3cfa67452e86699d
    .quad 0x3fe03fa97e79f000, 0x3d275e12e74f8bee
    .quad 0x3fe080748d542800, 0x3d3b8c3b78ce0adb
    .quad 0x3fe0c11650cf0000, 0x3d461752eb1152a5
    .quad 0x3fe1010826b18000, 0x3d4ea3c98a07d258
    .quad 0x3fe140ccdd4ae800, 0x3d1fcada197ed2c1
    .quad 0x3fe180633d744800, 0x3d22551707e07a41
    .quad 0x3fe1bf426e8e9800, 0x3d376aff6c055f55
    .quad 0x3fe1fdef5db3a000, 0x3d4442de8501d871
    .quad 0x3fe23c68c8201000, 0x3d270c749129a57a
    .quad 0x3fe27a23a05a8000, 0x3d4cb0ea30b214a6
    .quad 0xbfda8f9d1c354000, 0xbd4604f54f4f9853
    .quad 0xbfda1506aee3b000, 0xbd44ff93dbb28c80
    .quad 0xbfd99ae48aa53000, 0xbd0e6ed7003dfdf5
    .quad 0xbfd9213957df2000, 0xbd3e186ac01b3f7f
    .quad 0xbfd8a9228a043000, 0xbd49bc20cf8dd883
    .quad 0xbfd8306ebf51c000, 0xbd45c8266e480596
    .quad 0xbfd7b83a057f9000, 0xbd35f4f79f443745
    .quad 0xbfd741a637fca000, 0xbd4025f49ff0180d
    .quad 0xbfd6cb99e7aa4000, 0xbd412b5ad5a7002a
    .quad 0xbfd654f5e853d000, 0xbd44c7008c4a72a7
    .quad 0xbfd5dfff91d34000, 0xbd3f544ed390ba95
    .quad 0xbfd56b9933779000, 0xbd391dc031bae772
    .quad 0xbfd4f69f5d830000, 0xbd38f36dd24bae46
    .quad 0xbfd483602143d000, 0xbce09c599a327931
    .quad 0xbfd410b98a0d4000, 0xbd156a3c28e8042a
    .quad 0xbfd39d83e4060000, 0xbd447f1643c10456
    .quad 0xbfd32c15f8b57000, 0xbd0d6ee2e01d9231
    .quad 0xbfd2ba1c0891f000, 0xbd3795076c3da632
    .quad 0xbfd249f2ada03000, 0xbd2a7809feb5964f
    .quad 0xbfd1d9406c900000, 0xbd4546d73ea7c032
    .quad 0xbfd16935d34fb000, 0xbd2151c6348d84a4
    .quad 0xbfd0fb093a3fd000, 0xbd2bacac000943a5
    .quad 0xbfd08c588cda7000, 0xbd43c72c4f78dfa1
    .quad 0xbfd01d228cf40000, 0xbd3c6972c813e541
    .quad 0xbfcf5faa7e71a000, 0xbd3d157620c552c1
    .quad 0xbfce867e093dc000, 0xbd366fa6f3fffcc0
    .quad 0xbfcdac50fe6d4000, 0xbd2b6484bb8f2009
    .quad 0xbfccd398e83e8000, 0xbd05f5cde492c839
    .quad 0xbfcbfc5c1d5be000, 0xbd2784900e42b538
    .quad 0xbfcb26a0fb83e000, 0xbd4a5b99e91f69b7
    .quad 0xbfca4fed5abba000, 0xbd45976e8062c61f
    .quad 0xbfc97d45e2448000, 0xbd401c636755cd02
    .quad 0xbfc8a9ad0948a000, 0xbd4c89ba64f25a55
    .quad 0xbfc7d520a4220000, 0xbd216a44d008a53d
    .quad 0xbfc704b6c17f0000, 0xbd413a806d56d6ee
    .quad 0xbfc633609cb64000, 0xbd33f125177ec11c
    .quad 0xbfc563adff6b0000, 0xbd4d0837079422c3
    .quad 0xbfc495a582ff2000, 0xbd3ebd9313709ef4
    .quad 0xbfc3c6b62529a000, 0xbd42d2b08296bf5c
    .quad 0xbfc2f9786ad2e000, 0xbd3b5188c2483623
    .quad 0xbfc22df302746000, 0xbd3048e3c2505d3d
    .quad 0xbfc1618c543b8000, 0xbd45b8d6a3b61bd1
    .quad 0xbfc096e5a2260000, 0xbd4bde98232d61f6
    .quad 0xbfbf9c0b5c568000, 0xbd4d3483b7a56256
    .quad 0xbfbe089492ee4000, 0xbd405589fcd57f86
    .quad 0xbfbc78bae5580000, 0xbd35351d0387c197
    .quad 0xbfbaec8bfaf64000, 0xbd3d13cbabea0e44
    .quad 0xbfb95eb24969c000, 0xbd3727fab299d747
    .quad 0xbfb7d49341a08000, 0xbd4eeef8bcf7aa55
    .quad 0xbfb64e3caa930000, 0xbd31aad2031e3eca
    .quad 0xbfb4c647d2ea8000, 0xbceb43c4115c4fb7
    .quad 0xbfb3422b94a24000, 0xbd421b493a67e318
    .quad 0xbfb1bc75cf5a4000, 0xbd4d7db2139e8397
    .quad 0xbfb03aa8f8dc8000, 0xbd153121e9af5428
    .quad 0xbfad6e8ef48f8000, 0xbd38293c51765dbc
    .quad 0xbfaa6fbed7680000, 0xbd2b1c66db7cd724
    .quad 0xbfa778fdc1828000, 0xbd34378af2af5332
    .quad 0xbfa47f2e22550000, 0xbd2a424693c56dcd
    .quad 0xbfa18249a5368000, 0xbd441b0d5fdf534b
    .quad 0xbf9d1b35ee200000, 0xbd431fb72db4f24d
    .quad 0xbf97427d317a0000, 0xbd4700f14b03b093
    .quad 0xbf9163d20d100000, 0xbd46e8b9664fe33f
    .quad 0xbf872c1f4cf00000, 0xbd2b4934580fe573
    .quad 0xbf7709c46d780000, 0xbd4563ba56cde924
    .quad 0x0000000000000000, 0x0000000000000000
ExSse2PowReciprocals2:
    .quad 0x3ff0000000000000, 0x3fefff4000000000
    .quad 0x3feffe4000000000, 0x3feffd4000000000
    .quad 0x3feffc4000000000, 0x3feffb4000000000
    .quad 0x3feffa4000000000, 0x3feff94000000000
    .quad 0x3feff84000000000, 0x3feff74000000000
    .quad 0x3feff64000000000, 0x3feff54000000000
    .quad 0x3feff44000000000, 0x3feff34000000000
    .quad 0x3feff24000000000, 0x3feff14000000000
    .quad 0x3feff04000000000, 0x3fefef4000000000
    .quad 0x3fefee4000000000, 0x3fefed4000000000
    .quad 0x3fefec4000000000, 0x3fefeb4000000000
    .quad 0x3fefea4000000000, 0x3fefe94000000000
    .quad 0x3fefe84000000000, 0x3fefe74000000000
    .quad 0x3fefe64000000000, 0x3fefe54000000000
    .quad 0x3fefe44000000000, 0x3fefe34000000000
    .quad 0x3fefe24000000000, 0x3fefe14000000000
    .quad 0x3fefe04000000000, 0x3fefdf4000000000
    .quad 0x3fefde4000000000, 0x3fefdd4000000000
    .quad 0x3fefdc4000000000, 0x3fefdb4000000000
    .quad 0x3fefda4000000000, 0x3fefd94000000000
    .quad 0x3fefd84000000000, 0x3fefd74000000000
    .quad 0x3fefd64000000000, 0x3fefd54000000000
    .quad 0x3fefd44000000000, 0x3fefd34000000000
    .quad 0x3fefd28000000000, 0x3fefd18000000000
    .quad 0x3fefd08000000000, 0x3fefcf8000000000
    .quad 0x3fefce8000000000, 0x3fefcd8000000000
    .quad 0x3fefcc8000000000, 0x3fefcb8000000000
    .quad 0x3fefca8000000000, 0x3fefc98000000000
    .quad 0x3fefc88000000000, 0x3fefc78000000000
    .quad 0x3fefc68000000000, 0x3fefc58000000000
    .quad 0x3fefc48000000000, 0x3fefc38000000000
    .quad 0x3fefc28000000000, 0x3fefc18000000000
    .quad 0x3ff0100000000000, 0x3ff00fc000000000
    .quad 0x3ff00f8000000000, 0x3ff00f4000000000
    .quad 0x3ff00f0000000000, 0x3ff00ec000000000
    .quad 0x3ff00e8000000000, 0x3ff00e4000000000
    .quad 0x3ff00e0000000000, 0x3ff00dc000000000
    .quad 0x3ff00d8000000000, 0x3ff00d4000000000
    .quad 0x3ff00d0000000000, 0x3ff00cc000000000
    .quad 0x3ff00c8000000000, 0x3ff00c4000000000
    .quad 0x3ff00c0000000000, 0x3ff00bc000000000
    .quad 0x3ff00b8000000000, 0x3ff00b4000000000
    .quad 0x3ff00b0000000000, 0x3ff00ac000000000
    .quad 0x3ff00a8000000000, 0x3ff00a4000000000
    .quad 0x3ff00a0000000000, 0x3ff009c000000000
    .quad 0x3ff0098000000000, 0x3ff0094000000000
    .quad 0x3ff0090000000000, 0x3ff008c000000000
    .quad 0x3ff0088000000000, 0x3ff0084000000000
    .quad 0x3ff0080000000000, 0x3ff007c000000000
    .quad 0x3ff0078000000000, 0x3ff0074000000000
    .quad 0x3ff0070000000000, 0x3ff006c000000000
    .quad 0x3ff0068000000000, 0x3ff0064000000000
    .quad 0x3ff0060000000000, 0x3ff005c000000000
    .quad 0x3ff0058000000000, 0x3ff0054000000000
    .quad 0x3ff0050000000000, 0x3ff004c000000000
    .quad 0x3ff0048000000000, 0x3ff0044000000000
    .quad 0x3ff0040000000000, 0x3ff003c000000000
    .quad 0x3ff0038000000000, 0x3ff0034000000000
    .quad 0x3ff0030000000000, 0x3ff002c000000000
    .quad 0x3ff0028000000000, 0x3ff0024000000000
    .quad 0x3ff0020000000000, 0x3ff001c000000000
    .quad 0x3ff0018000000000, 0x3ff0014000000000
    .quad 0x3ff0010000000000, 0x3ff000c000000000
    .quad 0x3ff0008000000000, 0x3ff0004000000000
    .quad 0x3ff0000000000000, 0x0000000000000000
ExSse2PowLogarithms2:
    .quad 0x0000000000000000, 0x0000000000000000
    .quad 0x3f2150297c800000, 0x3d210909f6306155
    .quad 0x3f34332be0000000, 0x3d09518ce032f41d
    .quad 0x3f3fbe9f60c00000, 0x3d4ac9bc570c3b37
    .quad 0x3f45a537a3600000, 0x3d4325006127af86
    .quad 0x3f4b6b4dcbc00000, 0x3d3c621fbc9e2ad6
    .quad 0x3f5098c916300000, 0x3d3f7aec2cad082a
    .quad 0x3f537c0264100000, 0x3d4bdf2754a94bbe
    .quad 0x3f565f52d1000000, 0x3d46f089976214ec
    .quad 0x3f5942ba5e700000, 0x3d2645f4fefad48a
    .quad 0x3f5c26390dc00000, 0x3d394ecb87dff47f
    .quad 0x3f5f09cee0700000, 0x3d415d326245addf
    .quad 0x3f60f6bdebf80000, 0x3d492366d5b7121c
    .quad 0x3f62689ffae00000, 0x3d3360481790324f
    .quad 0x3f63da8d9da00000, 0x3d31fe61b7973265
    .quad 0x3f654c86d4f00000, 0x3d4d5202bf82be32
    .quad 0x3f66be8ba1980000, 0x3d3a5f8d1a33f641
    .quad 0x3f68309c04400000, 0x3d4f65693283bc5b
    .quad 0x3f69a2b7fdb00000, 0x3d4b05a072311cde
    .quad 0x3f6b14df8ea00000, 0x3d2da3ce84a38084
    .quad 0x3f6c8712b7c00000, 0x3d385b88ccf9e4bc
    .quad 0x3f6df95179d00000, 0x3d4138577c1eb13e
    .quad 0x3f6f6b9bd5880000, 0x3d4eb2dd71123ec2
    .quad 0x3f706ef8e5d40000, 0x3d4d0d7b6d01207a
    .quad 0x3f712829ae740000, 0x3d44fe53f52c6d10
    .quad 0x3f71e16045000000, 0x3d3f031f657d9491
    .quad 0x3f729a9ca9d40000, 0x3d45d9663a7e7da0
    .quad 0x3f7353dedd500000, 0x3d418e26d5dfd1bf
    .quad 0x3f740d26dfd00000, 0x3d38dc829af0262c
    .quad 0x3f74c674b1b00000, 0x3d408e4eb4d165e5
    .quad 0x3f757fc853500000, 0x3d3092346f3f705e
    .quad 0x3f763921c5080000, 0x3d4e3fa9e85711ee
    .quad 0x3f76f281073c0000, 0x3d4d59479023862b
    .quad 0x3f77abe61a480000, 0x3d40c38980430771
    .quad 0x3f786550fe880000, 0x3d1f92db260b1230
    .quad 0x3f791ec1b4580000, 0x3d150038c4b502c5
    .quad 0x3f79d8383c140000, 0x3d48cd3d7b281721
    .quad 0x3f7a91b496200000, 0x3d42c11f472c64ba
    .quad 0x3f7b4b36c2d40000, 0x3d4d0945eaf29dd2
    .quad 0x3f7c04bec2940000, 0x3d21e7318833be77
    .quad 0x3f7cbe4c95b40000, 0x3d462d58105ef8bf
    .quad 0x3f7d77e03c980000, 0x3d4f85219e901c30
    .quad 0x3f7e3179b7a00000, 0x3d3c51fbafc4227c
    .quad 0x3f7eeb1907240000, 0x3d400766896bf3ba
    .quad 0x3f7fa4be2b840000, 0x3d43558362ba179c
    .quad 0x3f802f3492900000, 0x3d2a3ccb5f4b8d2a
    .quad 0x3f8074d69a3c0000, 0x3d490b788dcc06d5
    .quad 0x3f80d1b1320e0000, 0x3d2b412556cf5977
    .quad 0x3f812e8eb4fc0000, 0x3d45c237732b1f78
    .quad 0x3f818b6f23380000, 0x3d45669defd365c1
    .quad 0x3f81e8527cf00000, 0x3d4589b8de73054b
    .quad 0x3f824538c2540000, 0x3d28fab914103d9c
    .quad 0x3f82a221f3900000, 0x3d47df970829f58a
    .quad 0x3f82ff0e10d60000, 0x3d4b0d87d80e4623
    .quad 0x3f835bfd1a560000, 0x3cf61343d497e17f
    .quad 0x3f83b8ef103a0000, 0x3d49f7f4ef56f96b
    .quad 0x3f8415e3f2b60000, 0x3d4859d5f817f2fa
    .quad 0x3f8472dbc1f80000, 0x3d3b2734e7bf7114
    .quad 0x3f84cfd67e2e0000, 0x3d3753903d1eeba1
    .quad 0x3f852cd427880000, 0x3d23a058a8f8ba37
    .quad 0x3f8589d4be340000, 0x3d37c2ec6bdcca43
    .quad 0x3f85e6d842620000, 0x3d43701d45acf2c4
    .quad 0x3f8643deb4420000, 0x3d3d6b197832ab27
    .quad 0x3f86a0e814020000, 0x3d411a9b5557b8cc
    .quad 0xbf7709c46d780000, 0xbd4563ba56cde924
    .quad 0xbf76adca91cc0000, 0xbd37a1a05bc6b74b
    .quad 0xbf7651cf479c0000, 0xbd461bfa6c8b2465
    .quad 0xbf75f5d28ee00000, 0xbd48fc8fd49e79d0
    .quad 0xbf7599d4678c0000, 0xbd4925a3c7b88c7c
    .quad 0xbf753dd4d1940000, 0xbd4b4606033fb2be
    .quad 0xbf74e1d3ccf00000, 0xbd20210971a52753
    .quad 0xbf7485d1598c0000, 0xbd4812a07c384c12
    .quad 0xbf7429cd77640000, 0xbd4c07239b769baa
    .quad 0xbf73cdc8266c0000, 0xbd44838a3ea90181
    .quad 0xbf7371c166980000, 0xbd288537c7f77e67
    .quad 0xbf7315b937d80000, 0xbd4575a30536968c
    .quad 0xbf72b9af9a280000, 0xbd2c45e11e2e7675
    .quad 0xbf725da48d740000, 0xbd4f8176c38b4ce6
    .quad 0xbf72019811bc0000, 0xbd1a700bd79ac8a3
    .quad 0xbf71a58a26e80000, 0xbd46fb3522850043
    .quad 0xbf71497accf40000, 0xbd4f08e7ddd3e76f
    .quad 0xbf70ed6a03d40000, 0xbd4ff2a8fb0fa804
    .quad 0xbf709157cb7c0000, 0xbd4e2fc0aec80d04
    .quad 0xbf70354423e00000, 0xbd4e332fcfabff4f
    .quad 0xbf6fb25e19f00000, 0xbd21aebe490c8214
    .quad 0xbf6efa310d600000, 0xbd4543b144a21404
    .quad 0xbf6e420122080000, 0xbd45215e0a197589
    .quad 0xbf6d89ce57d00000, 0xbd30cd2d2dbef9dd
    .quad 0xbf6cd198ae980000, 0xbd4370f2ebb44e84
    .quad 0xbf6c196026500000, 0xbd4a99c21180f792
    .quad 0xbf6b6124bee80000, 0xbd11b04ea788b3a9
    .quad 0xbf6aa8e678380000, 0xbd3d2d0d040e5bb2
    .quad 0xbf69f0a552380000, 0xbd201eaa7eae8a79
    .quad 0xbf6938614cc80000, 0xbd2b467aacd98f5b
    .quad 0xbf68801a67d00000, 0xbd4b3840d3f33c6b
    .quad 0xbf67c7d0a3480000, 0xbd25ec92da83377d
    .quad 0xbf670f83ff080000, 0xbd33ab2631d4676d
    .quad 0xbf6657347b000000, 0xbd38fd1349b69dfe
    .quad 0xbf659ee217180000, 0xbd41a8baa44fb97d
    .quad 0xbf64e68cd3380000, 0xbd4d828cbc5c5ff3
    .quad 0xbf642e34af500000, 0xbd44361aa8b3c316
    .quad 0xbf6375d9ab400000, 0xbd49e932f704de99
    .quad 0xbf62bd7bc6f80000, 0xbd42bd57c254b5e3
    .quad 0xbf62051b02600000, 0xbd167df372942ee0
    .quad 0xbf614cb75d580000, 0xbd3c729ec54d36cd
    .quad 0xbf609450d7d00000, 0xbd490ea5c63bcdf1
    .quad 0xbf5fb7cee3700000, 0xbd2d803cea0e76a9
    .quad 0xbf5e46f655d00000, 0xbd4d398b96b4f4d5
    .quad 0xbf5cd61806b00000, 0xbd4ea2cca3058bbd
    .quad 0xbf5b6533f5e00000, 0xbd3f3e6ba7bbdd88
    .quad 0xbf59f44a23200000, 0xbd442ddc05082614
    .quad 0xbf58835a8e500000, 0xbd40498534d8fe6d
    .quad 0xbf57126537400000, 0xbd2fa2a0fd4fca1c
    .quad 0xbf55a16a1db00000, 0xbd4efd6c9949b49b
    .quad 0xbf54306941900000, 0xbd4975aa0b715781
    .quad 0xbf52bf62a2a00000, 0xbd4b3ae86d7c16e7
    .quad 0xbf514e5640c00000, 0xbd3064bec2477c3f
    .quad 0xbf4fba8837600000, 0xbd20f3d834ceb438
    .quad 0xbf4cd85866800000, 0xbd433742d88c7aa2
    .quad 0xbf49f61d0ea00000, 0xbd48f98b25223470
    .quad 0xbf4713d62f600000, 0xbd4957c30af53ad3
    .quad 0xbf443183c8600000, 0xbd48218d1305b92f
    .quad 0xbf414f25d9400000, 0xbd492239f241b9b9
    .quad 0xbf3cd978c3800000, 0xbcd0642236ea2a75
    .quad 0xbf37148ec2800000, 0xbd40dfe447087803
    .quad 0xbf314f8daf400000, 0xbd3e3bcf284f9cb2
    .quad 0xbf2714eb11800000, 0xbd4e94d8dd523885
    .quad 0xbf1715193b000000, 0xbd17d35d328b2afe
    .quad 0x0000000000000000, 0x0000000000000000
ExSse2PowReciprocals3:
    .quad 0x3ff7154740000000, 0x3ff71545c0000000
    .quad 0x3ff7154440000000, 0x3ff7154300000000
    .quad 0x3ff7154180000000, 0x3ff7154000000000
    .quad 0x3ff7153e80000000, 0x3ff7153d40000000
    .quad 0x3ff7153bc0000000, 0x3ff7153a40000000
    .quad 0x3ff71538c0000000, 0x3ff7153780000000
    .quad 0x3ff7153600000000, 0x3ff7153480000000
    .quad 0x3ff7153300000000, 0x3ff7153180000000
    .quad 0x3ff7153040000000, 0x3ff7152ec0000000
    .quad 0x3ff7152d40000000, 0x3ff7152bc0000000
    .quad 0x3ff7152a80000000, 0x3ff7152900000000
    .quad 0x3ff7152780000000, 0x3ff7152600000000
    .quad 0x3ff71524c0000000, 0x3ff7152340000000
    .quad 0x3ff71521c0000000, 0x3ff7152040000000
    .quad 0x3ff7151ec0000000, 0x3ff7151d80000000
    .quad 0x3ff7151c00000000, 0x3ff7151a80000000
    .quad 0x3ff7151900000000, 0x3ff71517c0000000
    .quad 0x3ff7151640000000, 0x3ff71514c0000000
    .quad 0x3ff7151340000000, 0x3ff71511c0000000
    .quad 0x3ff7151080000000, 0x3ff7150f00000000
    .quad 0x3ff7150d80000000, 0x3ff7150c00000000
    .quad 0x3ff7150ac0000000, 0x3ff7150940000000
    .quad 0x3ff71507c0000000, 0x3ff7150640000000
    .quad 0x3ff7150500000000, 0x3ff7150380000000
    .quad 0x3ff7150200000000, 0x3ff7150080000000
    .quad 0x3ff714ff00000000, 0x3ff714fdc0000000
    .quad 0x3ff714fc40000000, 0x3ff714fac0000000
    .quad 0x3ff714f940000000, 0x3ff714f800000000
    .quad 0x3ff714f680000000, 0x3ff714f500000000
    .quad 0x3ff714f380000000, 0x3ff714f240000000
    .quad 0x3ff714f0c0000000, 0x3ff714ef40000000
    .quad 0x3ff714edc0000000, 0x3ff714ec40000000
    .quad 0x3ff714eb00000000, 0x3ff714e980000000
    .quad 0x3ff714e800000000, 0x3ff714e680000000
    .quad 0x3ff714e540000000, 0x3ff714e3c0000000
    .quad 0x3ff714e240000000, 0x3ff714e0c0000000
    .quad 0x3ff714df80000000, 0x3ff714de00000000
    .quad 0x3ff714dc80000000, 0x3ff714db00000000
    .quad 0x3ff714d980000000, 0x3ff714d840000000
    .quad 0x3ff714d6c0000000, 0x3ff714d540000000
    .quad 0x3ff714d3c0000000, 0x3ff714d280000000
    .quad 0x3ff714d100000000, 0x3ff714cf80000000
    .quad 0x3ff714ce00000000, 0x3ff714ccc0000000
    .quad 0x3ff714cb40000000, 0x3ff714c9c0000000
    .quad 0x3ff714c840000000, 0x3ff714c6c0000000
    .quad 0x3ff714c580000000, 0x3ff714c400000000
    .quad 0x3ff714c280000000, 0x3ff714c100000000
    .quad 0x3ff714bfc0000000, 0x3ff714be40000000
    .quad 0x3ff714bcc0000000, 0x3ff714bb40000000
    .quad 0x3ff714ba00000000, 0x3ff714b880000000
    .quad 0x3ff714b700000000, 0x3ff714b580000000
    .quad 0x3ff714b400000000, 0x3ff714b2c0000000
    .quad 0x3ff714b140000000, 0x3ff714afc0000000
    .quad 0x3ff714ae40000000, 0x3ff714ad00000000
    .quad 0x3ff714ab80000000, 0x3ff714aa00000000
    .quad 0x3ff714a880000000, 0x3ff714a740000000
    .quad 0x3ff714a5c0000000, 0x3ff714a440000000
    .quad 0x3ff714a2c0000000, 0x3ff714a140000000
    .quad 0x3ff714a000000000, 0x3ff7149e80000000
    .quad 0x3ff7149d00000000, 0x3ff7149b80000000
    .quad 0x3ff7149a40000000, 0x3ff71498c0000000
    .quad 0x3ff7149740000000, 0x3ff71495c0000000
    .quad 0x3ff7149480000000, 0x3ff7149300000000
    .quad 0x3ff7149180000000, 0x3ff7149000000000
    .quad 0x3ff715a380000000, 0x3ff715a2c0000000
    .quad 0x3ff715a240000000, 0x3ff715a180000000
    .quad 0x3ff715a0c0000000, 0x3ff715a000000000
    .quad 0x3ff7159f40000000, 0x3ff7159e80000000
    .quad 0x3ff7159dc0000000, 0x3ff7159d00000000
    .quad 0x3ff7159c40000000, 0x3ff7159bc0000000
    .quad 0x3ff7159b00000000, 0x3ff7159a40000000
    .quad 0x3ff7159980000000, 0x3ff71598c0000000
    .quad 0x3ff7159800000000, 0x3ff7159740000000
    .quad 0x3ff7159680000000, 0x3ff7159600000000
    .quad 0x3ff7159540000000, 0x3ff7159480000000
    .quad 0x3ff71593c0000000, 0x3ff7159300000000
    .quad 0x3ff7159240000000, 0x3ff7159180000000
    .quad 0x3ff71590c0000000, 0x3ff7159000000000
    .quad 0x3ff7158f80000000, 0x3ff7158ec0000000
    .quad 0x3ff7158e00000000, 0x3ff7158d40000000
    .quad 0x3ff7158c80000000, 0x3ff7158bc0000000
    .quad 0x3ff7158b00000000, 0x3ff7158a40000000
    .quad 0x3ff7158980000000, 0x3ff7158900000000
    .quad 0x3ff7158840000000, 0x3ff7158780000000
    .quad 0x3ff71586c0000000, 0x3ff7158600000000
    .quad 0x3ff7158540000000, 0x3ff7158480000000
    .quad 0x3ff71583c0000000, 0x3ff7158300000000
    .quad 0x3ff7158280000000, 0x3ff71581c0000000
    .quad 0x3ff7158100000000, 0x3ff7158040000000
    .quad 0x3ff7157f80000000, 0x3ff7157ec0000000
    .quad 0x3ff7157e00000000, 0x3ff7157d40000000
    .quad 0x3ff7157cc0000000, 0x3ff7157c00000000
    .quad 0x3ff7157b40000000, 0x3ff7157a80000000
    .quad 0x3ff71579c0000000, 0x3ff7157900000000
    .quad 0x3ff7157840000000, 0x3ff7157780000000
    .quad 0x3ff71576c0000000, 0x3ff7157640000000
    .quad 0x3ff7157580000000, 0x3ff71574c0000000
    .quad 0x3ff7157400000000, 0x3ff7157340000000
    .quad 0x3ff7157280000000, 0x3ff71571c0000000
    .quad 0x3ff7157100000000, 0x3ff7157040000000
    .quad 0x3ff7156fc0000000, 0x3ff7156f00000000
    .quad 0x3ff7156e40000000, 0x3ff7156d80000000
    .quad 0x3ff7156cc0000000, 0x3ff7156c00000000
    .quad 0x3ff7156b40000000, 0x3ff7156a80000000
    .quad 0x3ff7156a00000000, 0x3ff7156940000000
    .quad 0x3ff7156880000000, 0x3ff71567c0000000
    .quad 0x3ff7156700000000, 0x3ff7156640000000
    .quad 0x3ff7156580000000, 0x3ff71564c0000000
    .quad 0x3ff7156400000000, 0x3ff7156380000000
    .quad 0x3ff71562c0000000, 0x3ff7156200000000
    .quad 0x3ff7156140000000, 0x3ff7156080000000
    .quad 0x3ff7155fc0000000, 0x3ff7155f00000000
    .quad 0x3ff7155e40000000, 0x3ff7155d80000000
    .quad 0x3ff7155d00000000, 0x3ff7155c40000000
    .quad 0x3ff7155b80000000, 0x3ff7155ac0000000
    .quad 0x3ff7155a00000000, 0x3ff7155940000000
    .quad 0x3ff7155880000000, 0x3ff71557c0000000
    .quad 0x3ff7155700000000, 0x3ff7155680000000
    .quad 0x3ff71555c0000000, 0x3ff7155500000000
    .quad 0x3ff7155440000000, 0x3ff7155380000000
    .quad 0x3ff71552c0000000, 0x3ff7155200000000
    .quad 0x3ff7155140000000, 0x3ff71550c0000000
    .quad 0x3ff7155000000000, 0x3ff7154f40000000
    .quad 0x3ff7154e80000000, 0x3ff7154dc0000000
    .quad 0x3ff7154d00000000, 0x3ff7154c40000000
    .quad 0x3ff7154b80000000, 0x3ff7154ac0000000
    .quad 0x3ff7154a40000000, 0x3ff7154980000000
    .quad 0x3ff71548c0000000, 0x3ff7154800000000
    .quad 0x3ff7154740000000, 0x0000000000000000
ExSse2PowLogarithms3:
    .quad 0x0000000000000000, 0x0000000000000000
    .quad 0x3eb80000c0000000, 0x3d4722f0009be959
    .quad 0x3ec80001a0000000, 0x3d45e6576cb6dc2e
    .quad 0x3ed10001a0000000, 0x3d480762a98bdb6a
    .quad 0x3ed7000300000000, 0x3d231a4c495ec799
    .quad 0x3edd0004b0000000, 0x3d4926846928cda3
    .quad 0x3ee1800368000000, 0x3d4527509fdde667
    .quad 0x3ee4000470000000, 0x3d44fbd1292ae6da
    .quad 0x3ee70005d8000000, 0x3d4ef91cb226fd03
    .quad 0x3eea000778000000, 0x3d40978c9dc43b2e
    .quad 0x3eed000948000000, 0x3d33ae75bbe97951
    .quad 0x3eef800af0000000, 0x3d2d81b9a1639c05
    .quad 0x3ef140068c000000, 0x3d3d3aa4a1dd8452
    .quad 0x3ef2c007b8000000, 0x3d4d7bbe110bfb09
    .quad 0x3ef4400900000000, 0x3d43fbcb9ab61086
    .quad 0x3ef5c00a60000000, 0x3d421d94dff79062
    .quad 0x3ef7000b98000000, 0x3d43b8e9647408a2
    .quad 0x3ef8800d24000000, 0x3d4fd8ce39e1fdd4
    .quad 0x3efa000ecc000000, 0x3d439ab84e20bc42
    .quad 0x3efb80108c000000, 0x3d3dfd83269c6ac2
    .quad 0x3efcc01214000000, 0x3d3ca32ecd8004e0
    .quad 0x3efe401400000000, 0x3d47b472936c6005
    .quad 0x3effc01608000000, 0x3d31736ce8ef8e21
    .quad 0x3f00a00c14000000, 0x3d0617cfc138ccab
    .quad 0x3f01400cfe000000, 0x3d4e6d11d620108a
    .quad 0x3f02000e26000000, 0x3d2451827455b88d
    .quad 0x3f02c00f58000000, 0x3d435e7b8e426950
    .quad 0x3f03801098000000, 0x3d3296f937d77647
    .quad 0x3f044011e4000000, 0x3d2b6df6e16cae71
    .quad 0x3f04e01302000000, 0x3d2ff9376a2ea421
    .quad 0x3f05a01464000000, 0x3d438ebd204c10d2
    .quad 0x3f066015d4000000, 0x3d2b09d7e2fc6deb
    .quad 0x3f07201750000000, 0x3d099925641f4f35
    .quad 0x3f07c01896000000, 0x3cedfbf4f07288e3
    .quad 0x3f08801a28000000, 0x3d32a0616748ca2a
    .quad 0x3f09401bc6000000, 0x3d49cc1e9cba43ab
    .quad 0x3f0a001d72000000, 0x3d41ebd38173f5db
    .quad 0x3f0ac01f2a000000, 0x3d41af6954471a92
    .quad 0x3f0b6020a2000000, 0x3d44a88bd59f4b89
    .quad 0x3f0c202272000000, 0x3d137160b27044e6
    .quad 0x3f0ce0244c000000, 0x3d47d7f6c97ef2fc
    .quad 0x3f0da02634000000, 0x3d44e605e1bb0db2
    .quad 0x3f0e4027d4000000, 0x3d459d8417d4ebcf
    .quad 0x3f0f0029d4000000, 0x3cf5ca7f05f05027
    .quad 0x3f0fc02bde000000, 0x3d4363b1c234f566
    .quad 0x3f104016fb000000, 0x3d3b7b6ed1035771
    .quad 0x3f109017df000000, 0x3d38699e204367ef
    .quad 0x3f10f018f6000000, 0x3d44924bd9581118
    .quad 0x3f11501a14000000, 0x3d2252e80eb13b47
    .quad 0x3f11b01b37000000, 0x3d4c3c3381ce38a0
    .quad 0x3f12101c61000000, 0x3d4b88d24672a90d
    .quad 0x3f12601d5e000000, 0x3d4e1fc955055fef
    .quad 0x3f12c01e94000000, 0x3d36e18a547f3bc2
    .quad 0x3f13201fd0000000, 0x3ce9cbf2c6119ad4
    .quad 0x3f13802111000000, 0x3d4d03232a579871
    .quad 0x3f13d02222000000, 0x3d4d5c820ab96aa1
    .quad 0x3f14302370000000, 0x3d2ff6235a37497c
    .quad 0x3f149024c3000000, 0x3d4a4461e61bb95e
    .quad 0x3f14f0261d000000, 0x3d4431272c3ec2f0
    .quad 0x3f15402742000000, 0x3d424e2b9e3a8113
    .quad 0x3f15a028a7000000, 0x3d4a40baad7a3180
    .quad 0x3f16002a13000000, 0x3d33b2fef1b1988b
    .quad 0x3f16602b85000000, 0x3d01893f34559377
    .quad 0x3f16c02cfc000000, 0x3d4ffe120fb3ef44
    .quad 0x3f17102e3b000000, 0x3d120082c162d124
    .quad 0x3f17702fbe000000, 0x3d3e587c5b282967
    .quad 0x3f17d03148000000, 0x3d1df8f956673eac
    .quad 0x3f183032d7000000, 0x3d4ff8cd42de4f13
    .quad 0x3f1880342a000000, 0x3c83f84104915062
    .quad 0x3f18e035c5000000, 0x3d3484a765ad0e81
    .quad 0x3f19403766000000, 0x3d4c2a7e827b5b7c
    .quad 0x3f19a0390e000000, 0x3d45b9d9e619a5fe
    .quad 0x3f19f03a74000000, 0x3d4389fde2d65d47
    .quad 0x3f1a503c27000000, 0x3d4b2175bb6d7bcc
    .quad 0x3f1ab03de1000000, 0x3d34c0cf5c760a80
    .quad 0x3f1b103fa1000000, 0x3d046edae6d3e9a5
    .quad 0x3f1b704166000000, 0x3d4fd521af377bfc
    .quad 0x3f1bc042e6000000, 0x3d0cf59fe6ab1bfd
    .quad 0x3f1c2044b7000000, 0x3d3ccd20cc753db5
    .quad 0x3f1c80468f000000, 0x3d152df2a92669cc
    .quad 0x3f1ce0486c000000, 0x3d4e8cfdbe6ff5d7
    .quad 0x3f1d3049ff000000, 0x3d4e51b637245449
    .quad 0x3f1d904be9000000, 0x3d30855ccdda9dd0
    .quad 0x3f1df04dd8000000, 0x3d49dc0197d07430
    .quad 0x3f1e504fce000000, 0x3d431dc9bd27e20a
    .quad 0x3f1ea05175000000, 0x3d40ae402534fea4
    .quad 0x3f1f005376000000, 0x3d47fa77710aad2a
    .quad 0x3f1f60557e000000, 0x3d2bbdb4e113204b
    .quad 0x3f1fc0578b000000, 0x3d4d8d3b6e50d246
    .quad 0x3f20102ccf800000, 0x3d4bd3fc06a15de9
    .quad 0x3f20382daf800000, 0x3d4d93a1498ec6c9
    .quad 0x3f20682ebf800000, 0x3d33cb6df935a7f0
    .quad 0x3f20982fd2000000, 0x3d4de1089920cfda
    .quad 0x3f20c830e8000000, 0x3d4985b012a6b1ac
    .quad 0x3f20f031d2000000, 0x3d4913e1b9ba2290
    .quad 0x3f212032ee000000, 0x3d1624a57980edbc
    .quad 0x3f2150340c800000, 0x3d441ee709125ff3
    .quad 0x3f2180352e800000, 0x3d3a45e575f48b5d
    .quad 0x3f21a83622800000, 0x3d3501dd1e238a6c
    .quad 0x3f21d8374a000000, 0x3d4191bc1ea6aa2c
    .quad 0x3f22083875000000, 0x3ce323237921f7b0
    .quad 0x3f223839a2800000, 0x3d46b179d0781ff4
    .quad 0x3f22683ad3800000, 0x3d44c09dda134362
    .quad 0x3f22903bd4000000, 0x3d4652e31de50175
    .quad 0x3f22c03d0b000000, 0x3d137d77dcd68a32
    .quad 0x3f22f03e44800000, 0x3d4636fb2840cc02
    .quad 0x3f23203f81800000, 0x3d41a8e1979c27f4
    .quad 0x3f2348408c000000, 0x3d410dbf84163334
    .quad 0x3f237841ce800000, 0x3d4a8e042a7d4e75
    .quad 0x3f23a84314800000, 0x3d3772593772be29
    .quad 0x3f23d8445d800000, 0x3d223d4b2e8c031d
    .quad 0x3f24004572000000, 0x3d0c8072ca9dad06
    .quad 0x3f243046c0800000, 0x3d315a83ee313d33
    .quad 0x3f24604812000000, 0x3d473dc4088b7c68
    .quad 0x3f24904967000000, 0x3d3af34ea9dceae1
    .quad 0x3f24c04abf000000, 0x3d36c20ba0653485
    .quad 0x3f24e84be0000000, 0x3d39a63c847be3ff
    .quad 0x3f25184d3d800000, 0x3d48ca7750a55975
    .quad 0x3f25484e9e800000, 0x3d38db2a2d1381bb
    .quad 0x3f25785002800000, 0x3d2ef2461fbe7983
    .quad 0x3f25a0512d800000, 0x3d2c153bc40c395c
    .quad 0x3f25d05297000000, 0x3d4064fc5a39c232
    .quad 0x3f26005404000000, 0x3d070d1f7c4b597e
    .quad 0x3f26305573800000, 0x3d4a28e9bdbbc457
    .quad 0x3f265856a8800000, 0x3d474989ecc252f3
    .quad 0x3f2688581e000000, 0x3d4e13090fc01d57
    .quad 0x3f26b85997000000, 0x3d391227c8678403
    .quad 0x3f26e85b13000000, 0x3d155e22f244140d
    .quad 0xbf170fd210000000, 0xbd24caa429329aee
    .quad 0xbf16dfd2ce000000, 0xbd4cb96d8562dc37
    .quad 0xbf16bfd34d000000, 0xbd2813e19b9dbfb8
    .quad 0xbf168fd409000000, 0xbd34c1a453011cc5
    .quad 0xbf165fd4c3000000, 0xbd4cd61ac43e09bc
    .quad 0xbf162fd57c000000, 0xbd4d64cef90ca8ba
    .quad 0xbf15ffd634000000, 0xbd3819d713b1c267
    .quad 0xbf15cfd6ea000000, 0xbd319cda711db032
    .quad 0xbf159fd79e000000, 0xbd43a950c71a6171
    .quad 0xbf156fd851000000, 0xbd393b25eece00b9
    .quad 0xbf153fd902000000, 0xbd43ab308b5fe712
    .quad 0xbf151fd977000000, 0xbd4ca5e736256734
    .quad 0xbf14efda26000000, 0xbd40886b3b9c924d
    .quad 0xbf14bfdad3000000, 0xbd428441ff31aa38
    .quad 0xbf148fdb7f000000, 0xbd14cb421675c431
    .quad 0xbf145fdc29000000, 0xbcf8fb590baebb8d
    .quad 0xbf142fdcd1000000, 0xbd3a1f2ca38e93f3
    .quad 0xbf13ffdd78000000, 0xbd2dc25e83d52ed1
    .quad 0xbf13cfde1d000000, 0xbd3fd5b6efa081f3
    .quad 0xbf13afde8a000000, 0xbd49d89dd4f2bf07
    .quad 0xbf137fdf2d000000, 0xbd3e4f3d5d3a13b4
    .quad 0xbf134fdfce000000, 0xbd428fd96a5f7723
    .quad 0xbf131fe06e000000, 0xbd20452b288690a5
    .quad 0xbf12efe10c000000, 0xbd1d5f7c7e56ea2d
    .quad 0xbf12bfe1a8000000, 0xbd415fc47d421deb
    .quad 0xbf128fe243000000, 0xbd3a598ca8dc214b
    .quad 0xbf125fe2dc000000, 0xbd4712f1d7350f14
    .quad 0xbf122fe374000000, 0xbd3e24878efa43e1
    .quad 0xbf120fe3d8000000, 0xbd48adffee23f9f0
    .quad 0xbf11dfe46d000000, 0xbd4d81e00aec2d96
    .quad 0xbf11afe501000000, 0xbd406eddef9956b1
    .quad 0xbf117fe593000000, 0xbd4174f65e105551
    .quad 0xbf114fe624000000, 0xbcf284c306b71311
    .quad 0xbf111fe6b2000000, 0xbd4dcc69dfedbec3
    .quad 0xbf10efe740000000, 0xbd323b7cee38aa4b
    .quad 0xbf10bfe7cc000000, 0xbd144104fd28c140
    .quad 0xbf108fe856000000, 0xbd34171a36d6a695
    .quad 0xbf106fe8b1000000, 0xbd4354a0acea06cd
    .quad 0xbf103fe939000000, 0xbd2eb1b1fae67526
    .quad 0xbf100fe9bf000000, 0xbd343a73fc467e03
    .quad 0xbf0fbfd486000000, 0xbd4aa705ed090eca
    .quad 0xbf0f5fd58c000000, 0xbd4949cd0d4cde8e
    .quad 0xbf0effd690000000, 0xbd2816308340bd3d
    .quad 0xbf0e9fd790000000, 0xbcfb47fd2e8624a6
    .quad 0xbf0e3fd88c000000, 0xbd338fca5233867d
    .quad 0xbf0ddfd986000000, 0xbcf9cf14342e7c21
    .quad 0xbf0d9fda2a000000, 0xbd3388827d84b6e0
    .quad 0xbf0d3fdb1e000000, 0xbd3b3e0a6d6a2247
    .quad 0xbf0cdfdc0e000000, 0xbd4f92aec1df2a86
    .quad 0xbf0c7fdcfc000000, 0xbd4f9f3aa2200d30
    .quad 0xbf0c1fdde8000000, 0xbd3b894b32ad9b9f
    .quad 0xbf0bbfded0000000, 0xbd3405d8d2c46051
    .quad 0xbf0b5fdfb4000000, 0xbd445a0bd420a715
    .quad 0xbf0affe096000000, 0xbd39940136e0a90f
    .quad 0xbf0abfe12a000000, 0xbd46b0a6f2af86bb
    .quad 0xbf0a5fe206000000, 0xbd4bf4a2ca335408
    .quad 0xbf09ffe2e0000000, 0xbd3ea2d6b12e4d93
    .quad 0xbf099fe3b6000000, 0xbd40c6fd5fb7f840
    .quad 0xbf093fe48a000000, 0xbce555685c9c3116
    .quad 0xbf08dfe558000000, 0xbd4dfc70dfa2e7c3
    .quad 0xbf087fe626000000, 0xbd337897b84ac785
    .quad 0xbf081fe6f0000000, 0xbd1ca71ac6acd2d7
    .quad 0xbf07bfe7b6000000, 0xbd370c682f1de078
    .quad 0xbf077fe838000000, 0xbd45185d76c79d4c
    .quad 0xbf071fe8fa000000, 0xbd33bb0cdd985699
    .quad 0xbf06bfe9b8000000, 0xbd3976c00642b301
    .quad 0xbf065fea72000000, 0xbd4db1e6f5a163e7
    .quad 0xbf05ffeb2a000000, 0xbd4cc11808263596
    .quad 0xbf059febe0000000, 0xbd33d1dff912d171
    .quad 0xbf053fec92000000, 0xbd24a5ae52911a3a
    .quad 0xbf04dfed40000000, 0xbd3d050f249f8edc
    .quad 0xbf047fedec000000, 0xbd27d102dd924b0e
    .quad 0xbf043fee5c000000, 0xbd3e62957baad081
    .quad 0xbf03dfef02000000, 0xbd4376ad4524f2a0
    .quad 0xbf037fefa6000000, 0xbd2752913877e949
    .quad 0xbf031ff046000000, 0xbd292cb26a5ff847
    .quad 0xbf02bff0e2000000, 0xbd44da42ec6a2bae
    .quad 0xbf025ff17c000000, 0xbd4181e4056b600b
    .quad 0xbf01fff212000000, 0xbd4c420ca7722725
    .quad 0xbf019ff2a6000000, 0xbd451ab99454bc09
    .quad 0xbf015ff306000000, 0xbd4f4702fac61211
    .quad 0xbf00fff396000000, 0xbd23ccbf691e23e3
    .quad 0xbf009ff420000000, 0xbd48b7d85ede8a3b
    .quad 0xbf003ff4a8000000, 0xbd4a94f94a602836
    .quad 0xbeffbfea5c000000, 0xbd35151ebd4248b6
    .quad 0xbefeffeb60000000, 0xbd31312ebaebde60
    .quad 0xbefe3fec5c000000, 0xbd44bf0e08b2a851
    .quad 0xbefd7fed54000000, 0xbd3dfbe044563cdd
    .quad 0xbefcbfee44000000, 0xbd47553a6bb2cf4d
    .quad 0xbefc3feee4000000, 0xbd02b3272c9e1514
    .quad 0xbefb7fefc8000000, 0xbd4655cdd79568b8
    .quad 0xbefabff0a8000000, 0xbd4998c8c6a29955
    .quad 0xbef9fff184000000, 0xbd35e84003879074
    .quad 0xbef93ff258000000, 0xbd34cfa09595f318
    .quad 0xbef87ff324000000, 0xbd47f3d66389e086
    .quad 0xbef7bff3ec000000, 0xbd43982f0dd1df79
    .quad 0xbef6fff4ac000000, 0xbd4d54d70b7407c7
    .quad 0xbef63ff568000000, 0xbd4529cb1e4119e9
    .quad 0xbef5bff5e0000000, 0xbd4ea8cf63b0e57a
    .quad 0xbef4fff694000000, 0xbd1a872dd1f9867b
    .quad 0xbef43ff73c000000, 0xbd46113f80238647
    .quad 0xbef37ff7e0000000, 0xbd46e9d9772d7da6
    .quad 0xbef2bff880000000, 0xbd276ac184b1770c
    .quad 0xbef1fff918000000, 0xbd171e07ff78e451
    .quad 0xbef13ff9a8000000, 0xbd3c0a102a88bdf6
    .quad 0xbef07ffa34000000, 0xbd2cfa098be9e4a8
    .quad 0xbeef7ff570000000, 0xbd3d205955bedc7e
    .quad 0xbeee7ff618000000, 0xbd47b79acbd1c3d4
    .quad 0xbeecfff710000000, 0xbd37b870ff9b8582
    .quad 0xbeeb7ff7f8000000, 0xbd3c31fb1038dd6d
    .quad 0xbee9fff8d0000000, 0xbd4e6de6a68aa227
    .quad 0xbee87ff9a0000000, 0xbd4cdaf09ce4e699
    .quad 0xbee6fffa68000000, 0xbd32c03059eee94b
    .quad 0xbee57ffb20000000, 0xbd1fead0c4719fcc
    .quad 0xbee3fffbc8000000, 0xbd39656642e976ad
    .quad 0xbee2fffc30000000, 0xbd46c7329db21925
    .quad 0xbee17ffcc8000000, 0xbd389eab4517a5ce
    .quad 0xbedffffaa0000000, 0xbd3fdf0e3da560d7
    .quad 0xbedcfffba0000000, 0xbd0a7c3d4511fbcb
    .quad 0xbed9fffc80000000, 0xbd0780884d13df75
    .quad 0xbed6fffd40000000, 0xbd3ec0a3e439ae99
    .quad 0xbed3fffdf0000000, 0xbd36c139bbface01
    .quad 0xbed0fffe80000000, 0xbd4578e60a3c176b
    .quad 0xbecbfffe00000000, 0xbd3b5254714383f2
    .quad 0xbec7fffe80000000, 0xbd4764e185e2f8bb
    .quad 0xbec1ffff20000000, 0xbd4c67c0d84712a6
    .quad 0xbeb7ffff40000000, 0xbd3f05250dd0685f
    .quad 0xbea7ffff80000000, 0xbd40b553538e0e0c
    .quad 0x0000000000000000, 0x0000000000000000
ExSse2PowLogPolynomial:
    .quad 0x3fc47fd462b3b816, 0x3e79c3a6966457ee
    .quad 0xbfb550472a8bb463, 0xbfd62e4346694107
ExSse2PowTwoToJOver128:
    .quad 0x3ff0000000000000, 0x0000000000000000
    .quad 0x3ff0163da9fb3335, 0x3c9b61299ab8cdb7
    .quad 0x3ff02c9a3e778061, 0xbc719083535b085d
    .quad 0x3ff04315e86e7f85, 0xbc90a31c1977c96e
    .quad 0x3ff059b0d3158574, 0x3c8d73e2a475b465
    .quad 0x3ff0706b29ddf6de, 0xbc8c91dfe2b13c26
    .quad 0x3ff0874518759bc8, 0x3c6186be4bb284ff
    .quad 0x3ff09e3ecac6f383, 0x3c91487818316135
    .quad 0x3ff0b5586cf9890f, 0x3c98a62e4adc610a
    .quad 0x3ff0cc922b7247f7, 0x3c901edc16e24f71
    .quad 0x3ff0e3ec32d3d1a2, 0x3c403a1727c57b52
    .quad 0x3ff0fb66affed31b, 0xbc6b9bedc44ebd7b
    .quad 0x3ff11301d0125b51, 0xbc96c51039449b39
    .quad 0x3ff12abdc06c31cc, 0xbc51b514b36ca5c7
    .quad 0x3ff1429aaea92de0, 0xbc932fbf9af1369e
    .quad 0x3ff15a98c8a58e51, 0x3c82406ab9eeab09
    .quad 0x3ff172b83c7d517b, 0xbc819041b9d78a75
    .quad 0x3ff18af9388c8dea, 0xbc911023d1970f6b
    .quad 0x3ff1a35beb6fcb75, 0x3c8e5b4c7b4968e4
    .quad 0x3ff1bbe084045cd4, 0xbc995386352ef607
    .quad 0x3ff1d4873168b9aa, 0x3c9e016e00a2643c
    .quad 0x3ff1ed5022fcd91d, 0xbc91df98027bb78b
    .quad 0x3ff2063b88628cd6, 0x3c8dc775814a8494
    .quad 0x3ff21f49917ddc96, 0x3c82a97e9494a5ed
    .quad 0x3ff2387a6e756238, 0x3c99b07eb6c70572
    .quad 0x3ff251ce4fb2a63f, 0x3c8ac155bef4f4a4
    .quad 0x3ff26b4565e27cdd, 0x3c82bd339940e9d9
    .quad 0x3ff284dfe1f56381, 0xbc9a4c3a8c3f0d7d
    .quad 0x3ff29e9df51fdee1, 0x3c8612e8afad1255
    .quad 0x3ff2b87fd0dad990, 0xbc410adcd6381aa3
    .quad 0x3ff2d285a6e4030b, 0x3c90024754db41d4
    .quad 0x3ff2ecafa93e2f56, 0x3c71ca0f45d52383
    .quad 0x3ff306fe0a31b715, 0x3c86f46ad23182e4
    .quad 0x3ff32170fc4cd831, 0x3c8a9ce78e18047c
    .quad 0x3ff33c08b26416ff, 0x3c932721843659a5
    .quad 0x3ff356c55f929ff1, 0xbc8b5cee5c4e4628
    .quad 0x3ff371a7373aa9cb, 0xbc963aeabf42eae1
    .quad 0x3ff38cae6d05d866, 0xbc9e958d3c9904bc
    .quad 0x3ff3a7db34e59ff7, 0xbc75e436d661f5e2
    .quad 0x3ff3c32dc313a8e5, 0xbc9efff8375d29c3
    .quad 0x3ff3dea64c123422, 0x3c8ada0911f09ebb
    .quad 0x3ff3fa4504ac801c, 0xbc97d023f956f9f3
    .quad 0x3ff4160a21f72e2a, 0xbc5ef3691c309278
    .quad 0x3ff431f5d950a897, 0xbc81c7dde35f7998
    .quad 0x3ff44e086061892d, 0x3c489b7a04ef80cf
    .quad 0x3ff46a41ed1d0057, 0x3c9c944bd1648a76
    .quad 0x3ff486a2b5c13cd0, 0x3c73c1a3b69062f0
    .quad 0x3ff4a32af0d7d3de, 0x3c99cb62f3d1be56
    .quad 0x3ff4bfdad5362a27, 0x3c7d4397afec42e2
    .quad 0x3ff4dcb299fddd0d, 0x3c98ecdbbc6a7833
    .quad 0x3ff4f9b2769d2ca7, 0xbc94b309d25957e3
    .quad 0x3ff516daa2cf6642, 0xbc8f768569bd93ee
    .quad 0x3ff5342b569d4f82, 0xbc807abe1db13cac
    .quad 0x3ff551a4ca5d920f, 0xbc8d689cefede59a
    .quad 0x3ff56f4736b527da, 0x3c99bb2c011d93ac
    .quad 0x3ff58d12d497c7fd, 0x3c8295e15b9a1de7
    .quad 0x3ff5ab07dd485429, 0x3c96324c054647ac
    .quad 0x3ff5c9268a5946b7, 0x3c3c4b1b816986a2
    .quad 0x3ff5e76f15ad2148, 0x3c9ba6f93080e65d
    .quad 0x3ff605e1b976dc09, 0xbc93e2429b56de47
    .quad 0x3ff6247eb03a5585, 0xbc9383c17e40b496
    .quad 0x3ff6434634ccc320, 0xbc8c483c759d8932
    .quad 0x3ff6623882552225, 0xbc9bb60987591c33
    .quad 0x3ff68155d44ca973, 0x3c6038ae44f73e64
    .quad 0x3ff6a09e667f3bcd, 0xbc9bdd3413b26455
    .quad 0x3ff6c012750bdabf, 0xbc72895667ff0b0c
    .quad 0x3ff6dfb23c651a2f, 0xbc6bbe3a683c88aa
    .quad 0x3ff6ff7df9519484, 0xbc883c0f25860ef6
    .quad 0x3ff71f75e8ec5f74, 0xbc816e4786887a99
    .quad 0x3ff73f9a48a58174, 0xbc90a8d96c65d53b
    .quad 0x3ff75feb564267c9, 0xbc90245957316dd3
    .quad 0x3ff780694fde5d3f, 0x3c9866b80a02162c
    .quad 0x3ff7a11473eb0187, 0xbc841577ee04992f
    .quad 0x3ff7c1ed0130c132, 0x3c9f124cd1164dd5
    .quad 0x3ff7e2f336cf4e62, 0x3c705d02ba15797e
    .quad 0x3ff80427543e1a12, 0xbc927c86626d972a
    .quad 0x3ff82589994cce13, 0xbc9d4c1dd41532d7
    .quad 0x3ff8471a4623c7ad, 0xbc88d684a341cdfb
    .quad 0x3ff868d99b4492ed, 0xbc9fc6f89bd4f6ba
    .quad 0x3ff88ac7d98a6699, 0x3c9994c2f37cb53a
    .quad 0x3ff8ace5422aa0db, 0x3c96e9f156864b26
    .quad 0x3ff8cf3216b5448c, 0xbc70d55e32e9e3aa
    .quad 0x3ff8f1ae99157736, 0x3c85cc13a2e3976c
    .quad 0x3ff9145b0b91ffc6, 0xbc9dd6792e582523
    .quad 0x3ff93737b0cdc5e5, 0xbc675fc781b57ebb
    .quad 0x3ff95a44cbc8520f, 0xbc764b7c96a5f039
    .quad 0x3ff97d829fde4e50, 0xbc9d185b7c1b85d0
    .quad 0x3ff9a0f170ca07ba, 0xbc9173bd91cee632
    .quad 0x3ff9c49182a3f090, 0x3c7c7c46b071f2be
    .quad 0x3ff9e86319e32323, 0x3c7824ca78e64c6e
    .quad 0x3ffa0c667b5de565, 0xbc9359495d1cd532
    .quad 0x3ffa309bec4a2d33, 0x3c96305c7ddc36ab
    .quad 0x3ffa5503b23e255d, 0xbc9d2f6edb8d41e1
    .quad 0x3ffa799e1330b358, 0x3c9bcb7ecac563c6
    .quad 0x3ffa9e6b5579fdbf, 0x3c90fac90ef7fd31
    .quad 0x3ffac36bbfd3f37a, 0xbc8f9234cae76cd0
    .quad 0x3ffae89f995ad3ad, 0x3c97a1cd345dcc81
    .quad 0x3ffb0e07298db666, 0xbc9bdef54c80e424
    .quad 0x3ffb33a2b84f15fb, 0xbc62805e3084d707
    .quad 0x3ffb59728de5593a, 0xbc9c71dfbbba6de3
    .quad 0x3ffb7f76f2fb5e47, 0xbc75584f7e54ac3a
    .quad 0x3ffba5b030a1064a, 0xbc9efcd30e54292e
    .quad 0x3ffbcc1e904bc1d2, 0x3c823dd07a2d9e84
    .quad 0x3ffbf2c25bd71e09, 0xbc9efdca3f6b9c72
    .quad 0x3ffc199bdd85529c, 0x3c811065895048dd
    .quad 0x3ffc40ab5fffd07a, 0x3c9b4537e083c60a
    .quad 0x3ffc67f12e57d14b, 0x3c92884dff483cac
    .quad 0x3ffc8f6d9406e7b5, 0x3c71acbc48805c44
    .quad 0x3ffcb720dcef9069, 0x3c7503cbd1e949db
    .quad 0x3ffcdf0b555dc3fa, 0xbc8dd83b53829d72
    .quad 0x3ffd072d4a07897c, 0xbc9cbc3743797a9c
    .quad 0x3ffd2f87080d89f2, 0xbc9d487b719d8577
    .quad 0x3ffd5818dcfba487, 0x3c82ed02d75b3706
    .quad 0x3ffd80e316c98398, 0xbc911ec18beddfe8
    .quad 0x3ffda9e603db3285, 0x3c9c2300696db532
    .quad 0x3ffdd321f301b460, 0x3c92da5778f018c2
    .quad 0x3ffdfc97337b9b5f, 0xbc91a5cd4f184b5b
    .quad 0x3ffe264614f5a129, 0xbc97b627817a1496
    .quad 0x3ffe502ee78b3ff6, 0x3c839e8980a9cc8f
    .quad 0x3ffe7a51fbc74c83, 0x3c92d522ca0c8de1
    .quad 0x3ffea4afa2a490da, 0xbc9e9c23179c2893
    .quad 0x3ffecf482d8e67f1, 0xbc9c93f3b411ad8c
    .quad 0x3ffefa1bee615a27, 0x3c9dc7f486a4b6b0
    .quad 0x3fff252b376bba97, 0x3c93a1a5bf0d8e43
    .quad 0x3fff50765b6e4540, 0x3c99d3e12dd8a18a
    .quad 0x3fff7bfdad9cbe14, 0xbc9dbb12d0063509
    .quad 0x3fffa7c1819e90d8, 0x3c874853f3a5931e
    .quad 0x3fffd3c22b8f71f1, 0x3c62eb74966579e7
ExSse2PowRoundingShifter:
    .quad 0x4338000000000000, 0x4338000000000000    /* 1.5 * 2^52 */
ExSse2PowMantissaMask:
    .quad 0x000fffffffffffff, 0x000fffffffffffff
ExSse2PowOnePair:
    .quad 0x3ff0000000000000, 0x3ff0000000000000
ExSse2PowAbsoluteMask:
    .quad 0x7fffffffffffffff, 0x7fffffffffffffff
ExSse2PowExp2Polynomial:
    .quad 0x3f55d87fe78a6731, 0x3fac6b08d704a0bf
    .quad 0x3f83b2ab6fba4e77, 0x3fcebfbdff82c58e
ExSse2PowLn2:
    .quad 0x3fe62e42fefa39ef
ExSse2PowSplitMask:
    .quad 0xfffffffff8000000    /* keeps the top 27 bits */
ExSse2PowMinusOneOverLn2High:
    .quad 0xbff7154740000000    /* -1/ln2, high part */
ExSse2PowNaNPattern:
    .quad 0x7ff0000000000001
ExSse2PowPositiveInfinity:
    .quad 0x7ff0000000000000
ExSse2PowNegativeInfinity:
    .quad 0xfff0000000000000
ExSse2PowNegativeZero:
    .quad 0x8000000000000000
ExSse2PowSmallestNormal:
    .quad 0x0010000000000000
ExSse2PowDefaultNaN:
    .quad 0xfff8000000000000

/* atan's table: for j = 0..255, c = (j + 1)/32: atan(c) high (26 significant */
/* bits), atan(c) low (the remainder), c; entry 256: pi/2 high and low. */
    .p2align 4
ExSse2AtanTable:
ExSse2AtanTableEntries:
    .quad 0x3f9ffd55b8000000, 0x3ded4bb12542779d
    .quad 0x3fa0000000000000, 0x3faff55bb4000000
    .quad 0x3df967ef4e36cb28, 0x3fb0000000000000
    .quad 0x3fb7ee1824000000, 0x3e00178874609356
    .quad 0x3fb8000000000000, 0x3fbfd5ba98000000
    .quad 0x3e05617b6e32c898, 0x3fc0000000000000
    .quad 0x3fc3d6eee8000000, 0x3df8cc4d8b0d1d86
    .quad 0x3fc4000000000000, 0x3fc7b97b48000000
    .quad 0x3e1e72d811347b0b, 0x3fc8000000000000
    .quad 0x3fcb90d750000000, 0x3e1493051022f622
    .quad 0x3fcc000000000000, 0x3fcf5b75f8000000
    .quad 0x3e02c80dd62adb8f, 0x3fd0000000000000
    .quad 0x3fd18bf5a0000000, 0x3e285f8bc130ca47
    .quad 0x3fd2000000000000, 0x3fd3627734000000
    .quad 0x3e283f5e5e69c5ac, 0x3fd4000000000000
    .quad 0x3fd530ad98000000, 0x3e151cd49db53370
    .quad 0x3fd6000000000000, 0x3fd6f61940000000
    .quad 0x3e1e4def08e71546, 0x3fd8000000000000
    .quad 0x3fd8b24d38000000, 0x3e14a1b256db42e9
    .quad 0x3fda000000000000, 0x3fda64eec0000000
    .quad 0x3e2e611fe5b6427d, 0x3fdc000000000000
    .quad 0x3fdc0db4c8000000, 0x3e14ec9ef8cf8c64
    .quad 0x3fde000000000000, 0x3fddac6704000000
    .quad 0x3e161bb4f68adfc9, 0x3fe0000000000000
    .quad 0x3fdf40dd08000000, 0x3e2aa0a0be5c66d2
    .quad 0x3fe1000000000000, 0x3fe0657e94000000
    .quad 0x3e1b6619f8a92da8, 0x3fe2000000000000
    .quad 0x3fe1255d98000000, 0x3e3fde9547b50944
    .quad 0x3fe3000000000000, 0x3fe1e00ba8000000
    .quad 0x3e3ef7f59f9b5c83, 0x3fe4000000000000
    .quad 0x3fe2958e58000000, 0x3e2308e30dec318a
    .quad 0x3fe5000000000000, 0x3fe345f01c000000
    .quad 0x3e19c6f76881089c, 0x3fe6000000000000
    .quad 0x3fe3f13fb8000000, 0x3e13d2de87b3e2d2
    .quad 0x3fe7000000000000, 0x3fe4978fa0000000
    .quad 0x3e3934f7092419a8, 0x3fe8000000000000
    .quad 0x3fe538f578000000, 0x3e3c4830f5c8916b
    .quad 0x3fe9000000000000, 0x3fe5d58984000000
    .quad 0x3e38b4d8c0801472, 0x3fea000000000000
    .quad 0x3fe66d6638000000, 0x3e223e086d22b203
    .quad 0x3feb000000000000, 0x3fe700a7c4000000
    .quad 0x3e2784633ce7965b, 0x3fec000000000000
    .quad 0x3fe78f6bbc000000, 0x3e25d315e501a822
    .quad 0x3fed000000000000, 0x3fe819d0b4000000
    .quad 0x3e38ac52664089dd, 0x3fee000000000000
    .quad 0x3fe89ff5fc000000, 0x3e3abf8fbd548cb4
    .quad 0x3fef000000000000, 0x3fe921fb54000000
    .quad 0x3e010b4611a62633, 0x3ff0000000000000
    .quad 0x3fe9a000a8000000, 0x3e235bd8e2b2823c
    .quad 0x3ff0800000000000, 0x3fea1a25f0000000
    .quad 0x3e3641282f3a59e5, 0x3ff1000000000000
    .quad 0x3fea908af8000000, 0x3e32d8ea4ea2841a
    .quad 0x3ff1800000000000, 0x3feb034f38000000
    .quad 0x3e092721e4177297, 0x3ff2000000000000
    .quad 0x3feb7291b4000000, 0x3e1c4b7b38ed8cf6
    .quad 0x3ff2800000000000, 0x3febde70ec000000
    .quad 0x3e2439fe6cba9539, 0x3ff3000000000000
    .quad 0x3fec470abc000000, 0x3e3969e8096a61dc
    .quad 0x3ff3800000000000, 0x3fecac7c54000000
    .quad 0x3e3c237cf21b5c27, 0x3ff4000000000000
    .quad 0x3fed0ee224000000, 0x3e23886a64b27dce
    .quad 0x3ff4800000000000, 0x3fed6e57cc000000
    .quad 0x3e3a78564d1388d7, 0x3ff5000000000000
    .quad 0x3fedcaf82c000000, 0x3e2c1a6f38198d31
    .quad 0x3ff5800000000000, 0x3fee24dd44000000
    .quad 0x3e190aba2fbd6309, 0x3ff6000000000000
    .quad 0x3fee7c2040000000, 0x3e31a87c3778f594
    .quad 0x3ff6800000000000, 0x3feed0d97c000000
    .quad 0x3e1208391ed9d61c, 0x3ff7000000000000
    .quad 0x3fef232070000000, 0x3e3d758b8d41498c
    .quad 0x3ff7800000000000, 0x3fef730bd0000000
    .quad 0x3e340fb4d9007888, 0x3ff8000000000000
    .quad 0x3fefc0b170000000, 0x3e2ec926bf666465
    .quad 0x3ff8800000000000, 0x3ff006132c000000
    .quad 0x3e41a6b0bb6687bf, 0x3ff9000000000000
    .quad 0x3ff02abf68000000, 0x3e32f6d0ba07f176
    .quad 0x3ff9800000000000, 0x3ff04e6724000000
    .quad 0x3e4bd00eb85c4552, 0x3ffa000000000000
    .quad 0x3ff07113c4000000, 0x3e4549d108e15e27
    .quad 0x3ffa800000000000, 0x3ff092ce44000000
    .quad 0x3e48c29e61269f9b, 0x3ffb000000000000
    .quad 0x3ff0b39f4c000000, 0x3e46511d724b268b
    .quad 0x3ffb800000000000, 0x3ff0d38f2c000000
    .quad 0x3e16e827a42f23dd, 0x3ffc000000000000
    .quad 0x3ff0f2a5d8000000, 0x3e3fff0263cd585d
    .quad 0x3ffc800000000000, 0x3ff110eb00000000
    .quad 0x3e1fce7daed4d008, 0x3ffd000000000000
    .quad 0x3ff12e65f8000000, 0x3e419557641b49ef
    .quad 0x3ffd800000000000, 0x3ff14b1dd4000000
    .quad 0x3e3f90ce0eded2a9, 0x3ffe000000000000
    .quad 0x3ff1671958000000, 0x3e4101932a34b594
    .quad 0x3ffe800000000000, 0x3ff1825f04000000
    .quad 0x3e4a0186c7cd5b82, 0x3fff000000000000
    .quad 0x3ff19cf518000000, 0x3e48301ee6b48631
    .quad 0x3fff800000000000, 0x3ff1b6e190000000
    .quad 0x3e475df2236368cd, 0x4000000000000000
    .quad 0x3ff1d02a2c000000, 0x3e46e70a78e851d9
    .quad 0x4000400000000000, 0x3ff1e8d470000000
    .quad 0x3e4e2eae52816b65, 0x4000800000000000
    .quad 0x3ff200e5ac000000, 0x3e406eb0e9bed3ce
    .quad 0x4000c00000000000, 0x3ff21862f0000000
    .quad 0x3e4fd6f1b2910ec5, 0x4001000000000000
    .quad 0x3ff22f5124000000, 0x3e4ffb85a94a430e
    .quad 0x4001400000000000, 0x3ff245b4f8000000
    .quad 0x3e4791888486a48c, 0x4001800000000000
    .quad 0x3ff25b92ec000000, 0x3e417bd24514338e
    .quad 0x4001c00000000000, 0x3ff270ef54000000
    .quad 0x3e3a53a249665394, 0x4002000000000000
    .quad 0x3ff285ce58000000, 0x3e3c9731fa293642
    .quad 0x4002400000000000, 0x3ff29a33f8000000
    .quad 0x3e37bdbea481da3e, 0x4002800000000000
    .quad 0x3ff2ae2408000000, 0x3e4e991ca4052873
    .quad 0x4002c00000000000, 0x3ff2c1a240000000
    .quad 0x3e3d66dc360acb56, 0x4003000000000000
    .quad 0x3ff2d4b228000000, 0x3e01d1ae0e7bd892
    .quad 0x4003400000000000, 0x3ff2e75728000000
    .quad 0x3e20674a822dc7df, 0x4003800000000000
    .quad 0x3ff2f99488000000, 0x3e4b50da6122febc
    .quad 0x4003c00000000000, 0x3ff30b6d78000000
    .quad 0x3e36a4da8589532c, 0x4004000000000000
    .quad 0x3ff31ce4fc000000, 0x3e226268e9cd3682
    .quad 0x4004400000000000, 0x3ff32dfe00000000
    .quad 0x3e3c11c2172c6bce, 0x4004800000000000
    .quad 0x3ff33ebb58000000, 0x3e3df782abf530b1
    .quad 0x4004c00000000000, 0x3ff34f1fb8000000
    .quad 0x3e48cf584980d79b, 0x4005000000000000
    .quad 0x3ff35f2dc0000000, 0x3e400a0dd417c1d8
    .quad 0x4005400000000000, 0x3ff36ee7f0000000
    .quad 0x3e4512321da6fbed, 0x4005800000000000
    .quad 0x3ff37e50b8000000, 0x3e38fe91c5f13d98
    .quad 0x4005c00000000000, 0x3ff38d6a6c000000
    .quad 0x3e2c266a5bb4e206, 0x4006000000000000
    .quad 0x3ff39c374c000000, 0x3e3238f7af78f7a2
    .quad 0x4006400000000000, 0x3ff3aab984000000
    .quad 0x3e420f935623cb63, 0x4006800000000000
    .quad 0x3ff3b8f330000000, 0x3e1859ea2ea8da37
    .quad 0x4006c00000000000, 0x3ff3c6e650000000
    .quad 0x3e267008eb5b1d9b, 0x4007000000000000
    .quad 0x3ff3d494d8000000, 0x3e41f8ee4d8c3468
    .quad 0x4007400000000000, 0x3ff3e200ac000000
    .quad 0x3e45006cc570d645, 0x4007800000000000
    .quad 0x3ff3ef2b9c000000, 0x3e45ef249a156fa4
    .quad 0x4007c00000000000, 0x3ff3fc1768000000
    .quad 0x3e4bd42affebbe5c, 0x4008000000000000
    .quad 0x3ff408c5c4000000, 0x3e42c5bb163f992d
    .quad 0x4008400000000000, 0x3ff4153850000000
    .quad 0x3e40d97cc06c2894, 0x4008800000000000
    .quad 0x3ff42170a0000000, 0x3e4ae340d1e5c775
    .quad 0x4008c00000000000, 0x3ff42d7040000000
    .quad 0x3e31f9ec125611b7, 0x4009000000000000
    .quad 0x3ff43938a4000000, 0x3e35b4f1d47fe5a1
    .quad 0x4009400000000000, 0x3ff444cb3c000000
    .quad 0x3e37d780c613b6f7, 0x4009800000000000
    .quad 0x3ff4502968000000, 0x3e474fca44605208
    .quad 0x4009c00000000000, 0x3ff45b5480000000
    .quad 0x3e4b9a8d00cf2539, 0x400a000000000000
    .quad 0x3ff4664dd0000000, 0x3e3ce02f94e3b319
    .quad 0x400a400000000000, 0x3ff4711694000000
    .quad 0x3e3fedde1d92c3bc, 0x400a800000000000
    .quad 0x3ff47bb004000000, 0x3e3c4732d68be634
    .quad 0x400ac00000000000, 0x3ff4861b4c000000
    .quad 0x3e2f7ce1fea982c3, 0x400b000000000000
    .quad 0x3ff490598c000000, 0x3e400af173c0fbdf
    .quad 0x400b400000000000, 0x3ff49a6be0000000
    .quad 0x3e4061d292c3f0d9, 0x400b800000000000
    .quad 0x3ff4a45358000000, 0x3e38759bfd332878
    .quad 0x400bc00000000000, 0x3ff4ae10fc000000
    .quad 0x3e1962692c4fc176, 0x400c000000000000
    .quad 0x3ff4b7a5c8000000, 0x3e4392cd4c26fe1b
    .quad 0x400c400000000000, 0x3ff4c112b8000000
    .quad 0x3e4cfbe3187dd199, 0x400c800000000000
    .quad 0x3ff4ca58c0000000, 0x3e13b78c88a26f4c
    .quad 0x400cc00000000000, 0x3ff4d378c0000000
    .quad 0x3e3999a0cf1bd42d, 0x400d000000000000
    .quad 0x3ff4dc73a0000000, 0x3e393f1b44494636
    .quad 0x400d400000000000, 0x3ff4e54a38000000
    .quad 0x3e4c7367beab998c, 0x400d800000000000
    .quad 0x3ff4edfd64000000, 0x3e151079a0981511
    .quad 0x400dc00000000000, 0x3ff4f68de8000000
    .quad 0x3e433930bb269f3e, 0x400e000000000000
    .quad 0x3ff4fefc94000000, 0x3e41c53cfb940a04
    .quad 0x400e400000000000, 0x3ff5074a28000000
    .quad 0x3e430956168f4910, 0x400e800000000000
    .quad 0x3ff50f7760000000, 0x3e4ea540045e84bb
    .quad 0x400ec00000000000, 0x3ff51784f8000000
    .quad 0x3e40aa25cdb92387, 0x400f000000000000
    .quad 0x3ff51f739c000000, 0x3e4b1efb4d960003
    .quad 0x400f400000000000, 0x3ff5274400000000
    .quad 0x3e2dd4e551b9aece, 0x400f800000000000
    .quad 0x3ff52ef6c4000000, 0x3e47eea8b4210b39
    .quad 0x400fc00000000000, 0x3ff5368c94000000
    .quad 0x3e31e9cfc9a42e1b, 0x4010000000000000
    .quad 0x3ff53e0608000000, 0x3e42634e9107312e
    .quad 0x4010200000000000, 0x3ff54563c0000000
    .quad 0x3e318794c773e215, 0x4010400000000000
    .quad 0x3ff54ca64c000000, 0x3e4e7f48e86e8702
    .quad 0x4010600000000000, 0x3ff553ce48000000
    .quad 0x3e2408ec981357a9, 0x4010800000000000
    .quad 0x3ff55adc38000000, 0x3e3bab71a782c80a
    .quad 0x4010a00000000000, 0x3ff561d0ac000000
    .quad 0x3e375b852ff61d4e, 0x4010c00000000000
    .quad 0x3ff568ac28000000, 0x3e436d1ca43d8916
    .quad 0x4010e00000000000, 0x3ff56f6f30000000
    .quad 0x3e4d1f3537104891, 0x4011000000000000
    .quad 0x3ff5761a48000000, 0x3e23a2142ec6b750
    .quad 0x4011200000000000, 0x3ff57cade4000000
    .quad 0x3e37dba50fe7479a, 0x4011400000000000
    .quad 0x3ff5832a80000000, 0x3e4932bb843423ed
    .quad 0x4011600000000000, 0x3ff5899094000000
    .quad 0x3e4a6fe4d58f1b6f, 0x4011800000000000
    .quad 0x3ff58fe094000000, 0x3e2384a92ddbf7f0
    .quad 0x4011a00000000000, 0x3ff5961ae8000000
    .quad 0x3e460c2594a368d4, 0x4011c00000000000
    .quad 0x3ff59c4004000000, 0x3e447f5e78ab521e
    .quad 0x4011e00000000000, 0x3ff5a25050000000
    .quad 0x3e408a7300c61686, 0x4012000000000000
    .quad 0x3ff5a84c34000000, 0x3e23be0a215f8f50
    .quad 0x4012200000000000, 0x3ff5ae3410000000
    .quad 0x3e478e233a83e4ac, 0x4012400000000000
    .quad 0x3ff5b4084c000000, 0x3e4a08263a8e6771
    .quad 0x4012600000000000, 0x3ff5b9c948000000
    .quad 0x3e34c0d72e244c35, 0x4012800000000000
    .quad 0x3ff5bf775c000000, 0x3e43940431bd210b
    .quad 0x4012a00000000000, 0x3ff5c512e8000000
    .quad 0x3e3c5bb9e8c1c10c, 0x4012c00000000000
    .quad 0x3ff5ca9c44000000, 0x3dfaa57fd53cbaae
    .quad 0x4012e00000000000, 0x3ff5d013c4000000
    .quad 0x3dfadabd7e0aee86, 0x4013000000000000
    .quad 0x3ff5d579bc000000, 0x3e42a9fee487fcab
    .quad 0x4013200000000000, 0x3ff5dace84000000
    .quad 0x3e34dff1c02e7eb5, 0x4013400000000000
    .quad 0x3ff5e01268000000, 0x3e38df7c9a75fae2
    .quad 0x4013600000000000, 0x3ff5e545b8000000
    .quad 0x3e3b1a4c79381d41, 0x4013800000000000
    .quad 0x3ff5ea68c0000000, 0x3e43bbfd3134acc0
    .quad 0x4013a00000000000, 0x3ff5ef7bcc000000
    .quad 0x3e466f2bd383f92d, 0x4013c00000000000
    .quad 0x3ff5f47f24000000, 0x3e4f0412f8939478
    .quad 0x4013e00000000000, 0x3ff5f97314000000
    .quad 0x3e3254856d9dd5cb, 0x4014000000000000
    .quad 0x3ff5fe57dc000000, 0x3e1a3d8504f0de87
    .quad 0x4014200000000000, 0x3ff6032dc0000000
    .quad 0x3e3db31f5cdeaec3, 0x4014400000000000
    .quad 0x3ff607f508000000, 0x3dfa3d5ccafdcb05
    .quad 0x4014600000000000, 0x3ff60cadf0000000
    .quad 0x3e0f22265c6a071c, 0x4014800000000000
    .quad 0x3ff61158b8000000, 0x3e3e44d231f90cbe
    .quad 0x4014a00000000000, 0x3ff615f5a0000000
    .quad 0x3e49c660234f23f5, 0x4014c00000000000
    .quad 0x3ff61a84e8000000, 0x3e301dd7838c7d99
    .quad 0x4014e00000000000, 0x3ff61f06c4000000
    .quad 0x3e45495c46b782af, 0x4015000000000000
    .quad 0x3ff6237b74000000, 0x3e422c04afd7a5ff
    .quad 0x4015200000000000, 0x3ff627e330000000
    .quad 0x3e24815d20954589, 0x4015400000000000
    .quad 0x3ff62c3e2c000000, 0x3e35153f86deec92
    .quad 0x4015600000000000, 0x3ff6308ca0000000
    .quad 0x3e450f714969afbb, 0x4015800000000000
    .quad 0x3ff634cec4000000, 0x3e3badbbf36168e6
    .quad 0x4015a00000000000, 0x3ff63904c8000000
    .quad 0x3e44cd8c90418df9, 0x4015c00000000000
    .quad 0x3ff63d2ee4000000, 0x3dfc77ff464ba4cc
    .quad 0x4015e00000000000, 0x3ff6414d44000000
    .quad 0x3de298f71d04facd, 0x4016000000000000
    .quad 0x3ff6456018000000, 0x3e48ae3049917061
    .quad 0x4016200000000000, 0x3ff6496798000000
    .quad 0x3e2dc3d89d3a99a4, 0x4016400000000000
    .quad 0x3ff64d63ec000000, 0x3e0e12511525f2a5
    .quad 0x4016600000000000, 0x3ff6515540000000
    .quad 0x3e456f9ada35794c, 0x4016800000000000
    .quad 0x3ff6553bc8000000, 0x3e2f8f30a067da76
    .quad 0x4016a00000000000, 0x3ff65917a8000000
    .quad 0x3e478e550cde766a, 0x4016c00000000000
    .quad 0x3ff65ce910000000, 0x3e4b79ffe3d2e7d0
    .quad 0x4016e00000000000, 0x3ff660b02c000000
    .quad 0x3e1cda81794d2541, 0x4017000000000000
    .quad 0x3ff6646d1c000000, 0x3e48fe9ea5eefbf0
    .quad 0x4017200000000000, 0x3ff6682010000000
    .quad 0x3e4df4d31fcd70c1, 0x4017400000000000
    .quad 0x3ff66bc930000000, 0x3e3c7d911c0eee6b
    .quad 0x4017600000000000, 0x3ff66f689c000000
    .quad 0x3e4f3766b894b59d, 0x4017800000000000
    .quad 0x3ff672fe80000000, 0x3e4ffc7d02f89b98
    .quad 0x4017a00000000000, 0x3ff6768b00000000
    .quad 0x3e4996690df5852b, 0x4017c00000000000
    .quad 0x3ff67a0e40000000, 0x3e3e3d2742f162eb
    .quad 0x4017e00000000000, 0x3ff67d8860000000
    .quad 0x3e4de4cde4c9085a, 0x4018000000000000
    .quad 0x3ff680f988000000, 0x3e4d939889f0ae31
    .quad 0x4018200000000000, 0x3ff68461dc000000
    .quad 0x3de4d78d157ee252, 0x4018400000000000
    .quad 0x3ff687c174000000, 0x3e42ecaa09544e51
    .quad 0x4018600000000000, 0x3ff68b1878000000
    .quad 0x3e4ce963043357d6, 0x4018800000000000
    .quad 0x3ff68e670c000000, 0x3df6a28a9e282be5
    .quad 0x4018a00000000000, 0x3ff691ad44000000
    .quad 0x3e4bbc4ac2c88d71, 0x4018c00000000000
    .quad 0x3ff694eb4c000000, 0x3e2a2c3b001d18c8
    .quad 0x4018e00000000000, 0x3ff6982138000000
    .quad 0x3e44ea82948cf8df, 0x4019000000000000
    .quad 0x3ff69b4f2c000000, 0x3e45fdabbef520cb
    .quad 0x4019200000000000, 0x3ff69e7544000000
    .quad 0x3e445d6e69f296ef, 0x4019400000000000
    .quad 0x3ff6a1939c000000, 0x3e4633c1938e9425
    .quad 0x4019600000000000, 0x3ff6a4aa50000000
    .quad 0x3e4d562246bc8e5e, 0x4019800000000000
    .quad 0x3ff6a7b980000000, 0x3e2d7d30339b7d85
    .quad 0x4019a00000000000, 0x3ff6aac140000000
    .quad 0x3e3b907909467e87, 0x4019c00000000000
    .quad 0x3ff6adc1b0000000, 0x3e28021f521e096c
    .quad 0x4019e00000000000, 0x3ff6b0bae8000000
    .quad 0x3e086037d05ca8fa, 0x401a000000000000
    .quad 0x3ff6b3ad00000000, 0x3e3bf799b4676489
    .quad 0x401a200000000000, 0x3ff6b69814000000
    .quad 0x3e4540b076533be1, 0x401a400000000000
    .quad 0x3ff6b97c3c000000, 0x3e4d84f71fc8ea98
    .quad 0x401a600000000000, 0x3ff6bc5994000000
    .quad 0x3e32bf3b11977d7c, 0x401a800000000000
    .quad 0x3ff6bf302c000000, 0x3e47e2fb0c763ca6
    .quad 0x401aa00000000000, 0x3ff6c20024000000
    .quad 0x3e22c3702f81afcc, 0x401ac00000000000
    .quad 0x3ff6c4c98c000000, 0x3e301c285cfffb93
    .quad 0x401ae00000000000, 0x3ff6c78c7c000000
    .quad 0x3e46f58cab24735b, 0x401b000000000000
    .quad 0x3ff6ca4910000000, 0x3e195694d38764ab
    .quad 0x401b200000000000, 0x3ff6ccff54000000
    .quad 0x3e4b4c2930a4adba, 0x401b400000000000
    .quad 0x3ff6cfaf68000000, 0x3e35c847358f29f7
    .quad 0x401b600000000000, 0x3ff6d25958000000
    .quad 0x3e4a7aca1ada7c8a, 0x401b800000000000
    .quad 0x3ff6d4fd40000000, 0x3e3f4c9bbedeb557
    .quad 0x401ba00000000000, 0x3ff6d79b30000000
    .quad 0x3e3a369de9f9da8d, 0x401bc00000000000
    .quad 0x3ff6da333c000000, 0x3e42bcb7925188a0
    .quad 0x401be00000000000, 0x3ff6dcc578000000
    .quad 0x3e4dab2fe5ac6f37, 0x401c000000000000
    .quad 0x3ff6df51fc000000, 0x3e30a85ada634ba7
    .quad 0x401c200000000000, 0x3ff6e1d8d4000000
    .quad 0x3e350141972d7afb, 0x401c400000000000
    .quad 0x3ff6e45a14000000, 0x3e496344f1054222
    .quad 0x401c600000000000, 0x3ff6e6d5d4000000
    .quad 0x3e2e9a4960de1ed7, 0x401c800000000000
    .quad 0x3ff6e94c20000000, 0x3e25e96402f41f4c
    .quad 0x401ca00000000000, 0x3ff6ebbd0c000000
    .quad 0x3df42077226cd722, 0x401cc00000000000
    .quad 0x3ff6ee28a8000000, 0x3e21f21cd73fb01a
    .quad 0x401ce00000000000, 0x3ff6f08f04000000
    .quad 0x3e4a1aff5e6a858f, 0x401d000000000000
    .quad 0x3ff6f2f038000000, 0x3e3085fa489ecf00
    .quad 0x401d200000000000, 0x3ff6f54c4c000000
    .quad 0x3e437f8725a7829a, 0x401d400000000000
    .quad 0x3ff6f7a354000000, 0x3e4e2bcf4ac31fa1
    .quad 0x401d600000000000, 0x3ff6f9f564000000
    .quad 0x3e30fd3ef66c1c3b, 0x401d800000000000
    .quad 0x3ff6fc4284000000, 0x3e40957f767b5ea8
    .quad 0x401da00000000000, 0x3ff6fe8ac8000000
    .quad 0x3e427f95cb5940fa, 0x401dc00000000000
    .quad 0x3ff700ce40000000, 0x3e30908bb26c8754
    .quad 0x401de00000000000, 0x3ff7030cf8000000
    .quad 0x3e3403196e341e77, 0x401e000000000000
    .quad 0x3ff7054700000000, 0x3e3b9c3d9a4e6f96
    .quad 0x401e200000000000, 0x3ff7077c68000000
    .quad 0x3e2fad1f7bd24cfe, 0x401e400000000000
    .quad 0x3ff709ad3c000000, 0x3e35751e6e8b1342
    .quad 0x401e600000000000, 0x3ff70bd98c000000
    .quad 0x3e2b2c8660d4b2fd, 0x401e800000000000
    .quad 0x3ff70e0164000000, 0x3e35c6050be5b49a
    .quad 0x401ea00000000000, 0x3ff71024d4000000
    .quad 0x3e202019d6b1016c, 0x401ec00000000000
    .quad 0x3ff71243e4000000, 0x3e4d88975e2b7f7e
    .quad 0x401ee00000000000, 0x3ff7145eac000000
    .quad 0x3e004451c04b50d1, 0x401f000000000000
    .quad 0x3ff716752c000000, 0x3e4674230fe87b5e
    .quad 0x401f200000000000, 0x3ff718877c000000
    .quad 0x3e20cbd14b345ee3, 0x401f400000000000
    .quad 0x3ff71a95a0000000, 0x3e3e0a4fa234ee85
    .quad 0x401f600000000000, 0x3ff71c9fa8000000
    .quad 0x3e4a20a593da4558, 0x401f800000000000
    .quad 0x3ff71ea5a4000000, 0x3e2cd1b9d467c728
    .quad 0x401fa00000000000, 0x3ff720a798000000
    .quad 0x3e46700f732d3334, 0x401fc00000000000
    .quad 0x3ff722a598000000, 0x3e2a2ba735456050
    .quad 0x401fe00000000000, 0x3ff7249fa8000000
    .quad 0x3e44cb510b51983d, 0x4020000000000000
    .quad 0x3ff921fb54442d18, 0x3c91a62633145c07

    .att_syntax prefix
