/*===========================================================================
  exmsvcrt_cxxeh.S -- the assembly half of ExMsvcrt's C++ exception handler
  (exmsvcrt_cxxeh.c): Windows Vista SP2's msvcrt.dll routines that set EBP
  and ESP to another function's, or link and unlink registrations at fs:[0],
  which C cannot express. Instruction for instruction Vista's (the
  addresses in the comments are Vista's), with ExMsvcrt's names.

  Assembled by clang (Intel syntax, C preprocessor).

    __CxxFrameHandler3 / __CxxFrameHandler2 (0x70883859)
        the exported frame handler: FuncInfo in EAX from the function's
        thunk, the direction flag cleared, InternalCxxFrameHandler called.
    __security_check_cookie (0x708698D0)
        a guard registration's value checked against the guard cookie.
    __NLG_Notify / __NLG_Notify1 / __NLG_Call (0x7086C519)
        the non-local-goto notifications a debugger follows (the
        destination, its frame and a code in _NLG_Destination).
    _CallSettingFrame@12 (0x708834FE)
        a funclet (catch block, unwind action) called with the frame
        pointer of its function in EBP.
    _CallCatchBlock2 (0x7088349E) and CatchGuardHandler (0x7087E3DE)
        a catch block under a guard registration, whose handler sends what
        the catch block raises to the function's handler one catch level
        deeper, so the search starts at the try blocks inside it.
    _UnwindNestedFrames@8 (0x7088337A)
        RtlUnwind to a function's registration; the registrations that were
        on top (the exception dispatcher's) linked back above it.
    _JumpToContinuation@8 (0x70883ADF)
        resumes the function after its catch block with its EBP and ESP.
    _CallMemberFunction0/1/2 (0x70883CFE)
        a member function (ECX = object) with the arguments left on the
        stack.
    _CallSETranslator (0x708B309D) and TranslatorGuardHandler (0x708B3179)
        the structured-exception translator called under a guard
        registration: what it throws is handled by the function's handler
        at once (recursively), and control comes back to the translator's
        caller with its EBP and ESP.
    CallUnexpected (0x708B2CA2)
        unexpected() inside try { } catch (...) { record; throw; } -- the
        function's FuncInfo is Vista's own for that routine.

  The registrations' handlers (CatchGuardHandler, TranslatorGuardHandler,
  CallUnexpected's thunk) are listed in the image's safe exception handler
  table (.safeseh), as a compiler lists its own.
===========================================================================*/

    .def      @feat.00
    .scl      3
    .type     0
    .endef
    .globl    @feat.00
    .set      @feat.00, 1                     /* registers only safe handlers */

    .intel_syntax noprefix

/* The fields of the registrations and records used below. */
#define RECORD_FLAGS                    0x04  /* EXCEPTION_RECORD.ExceptionFlags  */
#define RECORD_UNWIND_FLAGS             0x66  /* EX_EXCEPTION_UNWIND              */
#define RECORD_NOT_UNWINDING            0xFFFFFFFD /* ~EXCEPTION_UNWINDING        */
#define NODE_FRAME_POINTER              0x0C  /* EBP = node + 0x0C                */
#define NODE_SAVED_STACK               (-4)   /* ESP kept before the node         */

/* CatchGuardRN */
#define CATCH_GUARD_COOKIE              0x08
#define CATCH_GUARD_FUNC_INFO           0x0C
#define CATCH_GUARD_REGISTRATION        0x10
#define CATCH_GUARD_CATCH_DEPTH         0x14

/* TranslatorGuardRN */
#define TRANSLATOR_GUARD_COOKIE         0x08
#define TRANSLATOR_GUARD_FUNC_INFO      0x0C
#define TRANSLATOR_GUARD_REGISTRATION   0x10
#define TRANSLATOR_GUARD_CATCH_DEPTH    0x14
#define TRANSLATOR_GUARD_MARKER         0x18
#define TRANSLATOR_GUARD_STACK          0x1C
#define TRANSLATOR_GUARD_FRAME          0x20
#define TRANSLATOR_GUARD_DID_UNWIND     0x24

/* _CallSETranslator's request for its continuation address. */
#define TRANSLATOR_CONTINUATION_REQUEST 0x123

#define NLG_CATCH_ENTER                 0x100
#define NLG_CATCH_LEAVE                 0x002

    .def      _ExMsvcrtCatchGuardHandler
    .scl      2
    .type     32
    .endef
    .def      _ExMsvcrtTranslatorGuardHandler
    .scl      2
    .type     32
    .endef
    .def      _ExMsvcrtCallUnexpectedFrameHandler
    .scl      3
    .type     32
    .endef
    .safeseh  _ExMsvcrtCatchGuardHandler
    .safeseh  _ExMsvcrtTranslatorGuardHandler
    .safeseh  _ExMsvcrtCallUnexpectedFrameHandler

/*---------------------------------------------------------------------------
  _NLG_Destination: where a non-local goto goes (signature, destination,
  code, frame pointer), read by a debugger stopped at __NLG_Dispatch.
---------------------------------------------------------------------------*/
    .data
    .p2align  2
    .globl    _ExMsvcrtNlgDestination
_ExMsvcrtNlgDestination:
    .long     0x19930520                      /* dwSig                        */
    .long     0                               /* uoffDestination              */
    .long     0                               /* dwCode                       */
    .long     0                               /* uoffFramePointer             */

    .text

/*---------------------------------------------------------------------------
  void __fastcall ExMsvcrtCheckGuardCookie(value) (Vista's
  __security_check_cookie, 0x708698D0): ECX against the guard cookie, every
  register kept; a mismatch never returns.
---------------------------------------------------------------------------*/
    .globl    @ExMsvcrtCheckGuardCookie@4
@ExMsvcrtCheckGuardCookie@4:
    cmp       ecx, dword ptr [_g_exMsvcrtGuardCookie]
    jne       .LGuardCookieFailure
    ret
.LGuardCookieFailure:
    jmp       _ExMsvcrtReportGuardFailure     /* does not return              */

/*---------------------------------------------------------------------------
  __CxxFrameHandler3 / __CxxFrameHandler2: (record, registration, context,
  dispatcher context) with EAX = FuncInfo; returns the disposition.
---------------------------------------------------------------------------*/
    .globl    _ExMsvcrt__CxxFrameHandler3
    .globl    _ExMsvcrt__CxxFrameHandler2
_ExMsvcrt__CxxFrameHandler3:
_ExMsvcrt__CxxFrameHandler2:
    push      ebp                             /* 70883859 */
    mov       ebp, esp
    sub       esp, 8
    push      ebx
    push      esi
    push      edi
    cld
    mov       dword ptr [ebp - 4], eax        /* FuncInfo                     */
    xor       eax, eax
    push      eax                             /* recursive: no                */
    push      eax                             /* marker registration: none    */
    push      eax                             /* catch depth: 0               */
    push      dword ptr [ebp - 4]             /* FuncInfo                     */
    push      dword ptr [ebp + 0x14]          /* dispatcher context           */
    push      dword ptr [ebp + 0x10]          /* context                      */
    push      dword ptr [ebp + 0x0C]          /* registration                 */
    push      dword ptr [ebp + 0x08]          /* exception record             */
    call      _ExMsvcrtInternalCxxFrameHandler
    add       esp, 0x20
    mov       dword ptr [ebp - 8], eax
    pop       edi
    pop       esi
    pop       ebx
    mov       eax, dword ptr [ebp - 8]
    mov       esp, ebp
    pop       ebp
    ret

/*---------------------------------------------------------------------------
  __NLG_Notify: [esp + 4] = code, EAX = destination (pops the code).
  __NLG_Notify1: ECX = code, EAX = destination (pops one stack dword).
  __NLG_Call: calls EAX.
---------------------------------------------------------------------------*/
    .globl    _ExMsvcrtNlgNotify
    .globl    _ExMsvcrtNlgNotify1
    .globl    _ExMsvcrtNlgDispatch
    .globl    _ExMsvcrtNlgCall
_ExMsvcrtNlgNotify1:
    push      ebx                             /* 7088354A */
    push      ecx
    mov       ebx, offset _ExMsvcrtNlgDestination
    jmp       .LNlgStore
_ExMsvcrtNlgNotify:
    push      ebx                             /* 7086C519 */
    push      ecx
    mov       ebx, offset _ExMsvcrtNlgDestination
    mov       ecx, dword ptr [esp + 0x0C]
.LNlgStore:
    mov       dword ptr [ebx + 8], ecx        /* dwCode                       */
    mov       dword ptr [ebx + 4], eax        /* uoffDestination              */
    mov       dword ptr [ebx + 0x0C], ebp     /* uoffFramePointer             */
    push      ebp
    push      ecx
    push      eax
_ExMsvcrtNlgDispatch:                         /* a debugger's breakpoint      */
    pop       eax
    pop       ecx
    pop       ebp
    pop       ecx
    pop       ebx
    ret       4

_ExMsvcrtNlgCall:
    call      eax                             /* 708853B1 */
    ret

/*---------------------------------------------------------------------------
  void *__stdcall ExMsvcrtCallSettingFrame(funclet, registration, code)
---------------------------------------------------------------------------*/
    .globl    _ExMsvcrtCallSettingFrame@12
_ExMsvcrtCallSettingFrame@12:
    push      ebp                             /* 708834FE */
    mov       ebp, esp
    sub       esp, 4
    push      ebx
    push      ecx
    mov       eax, dword ptr [ebp + 0x0C]     /* registration                 */
    add       eax, NODE_FRAME_POINTER
    mov       dword ptr [ebp - 4], eax        /* its function's frame pointer */
    mov       eax, dword ptr [ebp + 0x08]     /* the funclet                  */
    push      ebp
    push      dword ptr [ebp + 0x10]          /* the code (popped by Notify1) */
    mov       ecx, dword ptr [ebp + 0x10]
    mov       ebp, dword ptr [ebp - 4]        /* EBP: the function's          */
    call      _ExMsvcrtNlgNotify1
    push      esi
    push      edi
    call      eax                             /* the funclet; EAX: its answer */
    pop       edi
    pop       esi
    mov       ebx, ebp
    pop       ebp                             /* ours again                   */
    mov       ecx, dword ptr [ebp + 0x10]
    push      ebp
    mov       ebp, ebx
    cmp       ecx, NLG_CATCH_ENTER
    jne       .LNotifyLeave
    mov       ecx, NLG_CATCH_LEAVE            /* back from a catch block      */
.LNotifyLeave:
    push      ecx
    call      _ExMsvcrtNlgNotify1
    pop       ebp
    pop       ecx
    pop       ebx
    leave
    ret       0x0C

/*---------------------------------------------------------------------------
  void *__cdecl ExMsvcrtCallCatchBlock2(registration, funcInfo, handler,
                                        catchDepth, code)

  The guard registration (CatchGuardRN) on the stack:
      [ebp-0x18] next            [ebp-0x0C] FuncInfo
      [ebp-0x14] the handler     [ebp-0x08] the function's registration
      [ebp-0x10] cookie ^ node   [ebp-0x04] catch depth + 1
---------------------------------------------------------------------------*/
    .globl    _ExMsvcrtCallCatchBlock2
_ExMsvcrtCallCatchBlock2:
    push      ebp                             /* 7088349E */
    mov       ebp, esp
    sub       esp, 0x18
    mov       eax, dword ptr [_g_exMsvcrtGuardCookie]
    and       dword ptr [ebp - 0x18], 0
    lea       ecx, [ebp - 0x18]
    xor       eax, ecx
    mov       ecx, dword ptr [ebp + 0x08]     /* registration                 */
    mov       dword ptr [ebp - 0x10], eax
    mov       eax, dword ptr [ebp + 0x0C]
    mov       dword ptr [ebp - 0x0C], eax     /* FuncInfo                     */
    mov       eax, dword ptr [ebp + 0x14]
    inc       eax                             /* one catch level deeper       */
    mov       dword ptr [ebp - 0x14], offset _ExMsvcrtCatchGuardHandler
    mov       dword ptr [ebp - 0x08], ecx
    mov       dword ptr [ebp - 0x04], eax
    mov       eax, dword ptr fs:[0]
    mov       dword ptr [ebp - 0x18], eax
    lea       eax, [ebp - 0x18]
    mov       dword ptr fs:[0], eax           /* linked                       */
    push      dword ptr [ebp + 0x18]          /* code                         */
    push      ecx                             /* registration                 */
    push      dword ptr [ebp + 0x10]          /* the catch block              */
    call      _ExMsvcrtCallSettingFrame@12
    mov       ecx, eax
    mov       eax, dword ptr [ebp - 0x18]
    mov       dword ptr fs:[0], eax           /* unlinked                     */
    mov       eax, ecx                        /* where to continue            */
    leave
    ret

/*---------------------------------------------------------------------------
  CatchGuardHandler(record, guard, context, dispatcher context): the guard
  checked, the function's handler called for the exception with the guard
  as the marker and its catch depth.
---------------------------------------------------------------------------*/
    .globl    _ExMsvcrtCatchGuardHandler
_ExMsvcrtCatchGuardHandler:
    push      ebp                             /* 7087E3DE */
    mov       ebp, esp
    push      esi
    cld
    mov       esi, dword ptr [ebp + 0x0C]     /* the guard                    */
    mov       ecx, dword ptr [esi + CATCH_GUARD_COOKIE]
    xor       ecx, esi
    call      @ExMsvcrtCheckGuardCookie@4
    push      0                               /* recursive: no                */
    push      esi                             /* marker registration          */
    push      dword ptr [esi + CATCH_GUARD_CATCH_DEPTH]
    push      dword ptr [esi + CATCH_GUARD_FUNC_INFO]
    push      0                               /* dispatcher context           */
    push      dword ptr [ebp + 0x10]          /* context                      */
    push      dword ptr [esi + CATCH_GUARD_REGISTRATION]
    push      dword ptr [ebp + 0x08]          /* exception record             */
    call      _ExMsvcrtInternalCxxFrameHandler
    add       esp, 0x20
    pop       esi
    pop       ebp
    ret

/*---------------------------------------------------------------------------
  void __stdcall ExMsvcrtUnwindNestedFrames(registration, record)
---------------------------------------------------------------------------*/
    .globl    _ExMsvcrtUnwindNestedFrames@8
_ExMsvcrtUnwindNestedFrames@8:
    push      ebp                             /* 7088337A */
    mov       ebp, esp
    push      ecx
    push      ecx
    push      ebx
    push      esi
    push      edi
    mov       esi, dword ptr fs:[0]
    mov       dword ptr [ebp - 4], esi        /* the head now (the dispatcher's) */
    mov       dword ptr [ebp - 8], offset .LUnwindReturn
    push      0                               /* return value                 */
    push      dword ptr [ebp + 0x0C]          /* exception record             */
    push      dword ptr [ebp - 8]             /* target IP                    */
    push      dword ptr [ebp + 0x08]          /* target frame                 */
    call      dword ptr [__imp__RtlUnwind@16]
.LUnwindReturn:
    mov       eax, dword ptr [ebp + 0x0C]
    mov       eax, dword ptr [eax + RECORD_FLAGS]
    and       eax, RECORD_NOT_UNWINDING       /* the record is dispatched again */
    mov       ecx, dword ptr [ebp + 0x0C]
    mov       dword ptr [ecx + RECORD_FLAGS], eax
    mov       edi, dword ptr fs:[0]
    mov       ebx, dword ptr [ebp - 4]
    mov       dword ptr [ebx], edi            /* the old head above what is left */
    mov       dword ptr fs:[0], ebx
    pop       edi
    pop       esi
    pop       ebx
    leave
    ret       8

/*---------------------------------------------------------------------------
  void __stdcall ExMsvcrtJumpToContinuation(address, registration)
---------------------------------------------------------------------------*/
    .globl    _ExMsvcrtJumpToContinuation@8
_ExMsvcrtJumpToContinuation@8:
    push      ebp                             /* 70883ADF */
    mov       ebp, esp
    push      ecx
    push      ebx
    mov       eax, dword ptr [ebp + 0x0C]
    add       eax, NODE_FRAME_POINTER
    mov       dword ptr [ebp - 4], eax        /* the function's EBP           */
    mov       ebx, dword ptr fs:[0]
    mov       eax, dword ptr [ebx]
    mov       dword ptr fs:[0], eax           /* the dispatcher's registration off */
    mov       eax, dword ptr [ebp + 0x08]
    mov       ebx, dword ptr [ebp + 0x0C]
    mov       ebp, dword ptr [ebp - 4]
    mov       esp, dword ptr [ebx + NODE_SAVED_STACK]
    jmp       eax

/*---------------------------------------------------------------------------
  ExMsvcrtCallMemberFunction0/1/2(object, function [, argument [, flag]])
  (stdcall): ECX = object, the return address put in place of the
  function's address, and on to the function, which returns past the
  arguments left for it.
---------------------------------------------------------------------------*/
    .globl    _ExMsvcrtCallMemberFunction0@8
    .globl    _ExMsvcrtCallMemberFunction1@12
    .globl    _ExMsvcrtCallMemberFunction2@16
_ExMsvcrtCallMemberFunction0@8:
_ExMsvcrtCallMemberFunction1@12:
_ExMsvcrtCallMemberFunction2@16:
    pop       eax                             /* 70883CFE: the return address */
    pop       ecx                             /* the object                   */
    xchg      dword ptr [esp], eax            /* EAX: the function            */
    jmp       eax

/*---------------------------------------------------------------------------
  BOOL __cdecl ExMsvcrtCallSETranslator(record, registration, context,
      dispatcher context, funcInfo, catchDepth, marker registration)

  The guard registration (TranslatorGuardRN) on the stack:
      [ebp-0x28] next              [ebp-0x14] catch depth
      [ebp-0x24] the handler       [ebp-0x10] marker registration
      [ebp-0x20] cookie ^ node     [ebp-0x0C] ESP to come back with
      [ebp-0x1C] FuncInfo          [ebp-0x08] EBP to come back with
      [ebp-0x18] registration      [ebp-0x04] unwound by RtlUnwind?
  and [ebp-0x38] the answer, [ebp-0x34] EXCEPTION_POINTERS, [ebp-0x2C] the
  translator. A record of TRANSLATOR_CONTINUATION_REQUEST asks for the
  continuation address (stored at the "registration" argument).
---------------------------------------------------------------------------*/
    .globl    _ExMsvcrtCallSETranslator
_ExMsvcrtCallSETranslator:
    push      ebp                             /* 708B309D */
    mov       ebp, esp
    sub       esp, 0x38
    push      ebx
    cmp       dword ptr [ebp + 0x08], TRANSLATOR_CONTINUATION_REQUEST
    jne       .LCallTranslator
    mov       eax, offset .LTranslatorContinuation
    mov       ecx, dword ptr [ebp + 0x0C]
    mov       dword ptr [ecx], eax
    xor       eax, eax
    inc       eax
    jmp       .LTranslatorReturn
.LCallTranslator:
    and       dword ptr [ebp - 0x28], 0
    mov       dword ptr [ebp - 0x24], offset _ExMsvcrtTranslatorGuardHandler
    mov       eax, dword ptr [_g_exMsvcrtGuardCookie]
    lea       ecx, [ebp - 0x28]
    xor       eax, ecx
    mov       dword ptr [ebp - 0x20], eax
    mov       eax, dword ptr [ebp + 0x18]
    mov       dword ptr [ebp - 0x1C], eax     /* FuncInfo                     */
    mov       eax, dword ptr [ebp + 0x0C]
    mov       dword ptr [ebp - 0x18], eax     /* registration                 */
    mov       eax, dword ptr [ebp + 0x1C]
    mov       dword ptr [ebp - 0x14], eax     /* catch depth                  */
    mov       eax, dword ptr [ebp + 0x20]
    mov       dword ptr [ebp - 0x10], eax     /* marker registration          */
    and       dword ptr [ebp - 0x0C], 0
    and       dword ptr [ebp - 0x08], 0
    and       dword ptr [ebp - 0x04], 0       /* not unwound                  */
    mov       dword ptr [ebp - 0x0C], esp
    mov       dword ptr [ebp - 0x08], ebp
    mov       eax, dword ptr fs:[0]
    mov       dword ptr [ebp - 0x28], eax
    lea       eax, [ebp - 0x28]
    mov       dword ptr fs:[0], eax           /* linked                       */
    mov       dword ptr [ebp - 0x38], 1       /* answer if it does not return */
    mov       eax, dword ptr [ebp + 0x08]
    mov       dword ptr [ebp - 0x34], eax     /* EXCEPTION_POINTERS.record    */
    mov       eax, dword ptr [ebp + 0x10]
    mov       dword ptr [ebp - 0x30], eax     /*                   .context   */
    call      _ExMsvcrtCurrentTranslator
    mov       dword ptr [ebp - 0x2C], eax
    lea       eax, [ebp - 0x34]
    push      eax
    mov       eax, dword ptr [ebp + 0x08]
    push      dword ptr [eax]                 /* the exception code           */
    call      dword ptr [ebp - 0x2C]          /* translator(code, pointers)   */
    pop       ecx
    pop       ecx
    and       dword ptr [ebp - 0x38], 0       /* it returned: nothing done    */
.LTranslatorContinuation:                     /* 708B3148 */
    cmp       dword ptr [ebp - 0x04], 0
    je        .LUnlinkTranslatorGuard
    mov       ebx, dword ptr fs:[0]           /* unwound: relink above        */
    mov       eax, dword ptr [ebx]
    mov       ebx, dword ptr [ebp - 0x28]
    mov       dword ptr [ebx], eax
    mov       dword ptr fs:[0], ebx
    jmp       .LTranslatorAnswer
.LUnlinkTranslatorGuard:
    mov       eax, dword ptr [ebp - 0x28]
    mov       dword ptr fs:[0], eax           /* unlinked                     */
.LTranslatorAnswer:
    mov       eax, dword ptr [ebp - 0x38]
.LTranslatorReturn:
    pop       ebx
    leave
    ret

/*---------------------------------------------------------------------------
  TranslatorGuardHandler(record, guard, context, dispatcher context): an
  unwind is noted; otherwise what the translator raised goes to the
  function's handler at once (recursive), the frames above the guard are
  unwound unless that already happened, and control resumes in
  _CallSETranslator with its EBP and ESP.
---------------------------------------------------------------------------*/
    .globl    _ExMsvcrtTranslatorGuardHandler
_ExMsvcrtTranslatorGuardHandler:
    push      ebp                             /* 708B3179 */
    mov       ebp, esp
    push      ecx                             /* [ebp-4]: the continuation    */
    push      ebx
    cld
    mov       eax, dword ptr [ebp + 0x0C]     /* the guard                    */
    mov       ecx, dword ptr [eax + TRANSLATOR_GUARD_COOKIE]
    xor       ecx, dword ptr [ebp + 0x0C]
    call      @ExMsvcrtCheckGuardCookie@4
    mov       eax, dword ptr [ebp + 0x08]
    mov       eax, dword ptr [eax + RECORD_FLAGS]
    and       eax, RECORD_UNWIND_FLAGS
    je        .LTranslatedException
    mov       eax, dword ptr [ebp + 0x0C]
    mov       dword ptr [eax + TRANSLATOR_GUARD_DID_UNWIND], 1
    xor       eax, eax
    inc       eax                             /* ExceptionContinueSearch      */
    jmp       .LTranslatorGuardReturn
.LTranslatedException:
    push      1                               /* recursive                    */
    mov       eax, dword ptr [ebp + 0x0C]
    push      dword ptr [eax + TRANSLATOR_GUARD_MARKER]
    mov       eax, dword ptr [ebp + 0x0C]
    push      dword ptr [eax + TRANSLATOR_GUARD_CATCH_DEPTH]
    mov       eax, dword ptr [ebp + 0x0C]
    push      dword ptr [eax + TRANSLATOR_GUARD_FUNC_INFO]
    push      0                               /* dispatcher context           */
    push      dword ptr [ebp + 0x10]          /* context                      */
    mov       eax, dword ptr [ebp + 0x0C]
    push      dword ptr [eax + TRANSLATOR_GUARD_REGISTRATION]
    push      dword ptr [ebp + 0x08]          /* exception record             */
    call      _ExMsvcrtInternalCxxFrameHandler
    add       esp, 0x20
    mov       eax, dword ptr [ebp + 0x0C]
    cmp       dword ptr [eax + TRANSLATOR_GUARD_DID_UNWIND], 0
    jne       .LAskTranslatorContinuation
    push      dword ptr [ebp + 0x08]
    push      dword ptr [ebp + 0x0C]
    call      _ExMsvcrtUnwindNestedFrames@8
.LAskTranslatorContinuation:
    push      0
    push      0
    push      0
    push      0
    push      0
    lea       eax, [ebp - 4]
    push      eax
    push      TRANSLATOR_CONTINUATION_REQUEST
    call      _ExMsvcrtCallSETranslator
    add       esp, 0x1C
    mov       eax, dword ptr [ebp - 4]
    mov       ebx, dword ptr [ebp + 0x0C]
    mov       esp, dword ptr [ebx + TRANSLATOR_GUARD_STACK]
    mov       ebp, dword ptr [ebx + TRANSLATOR_GUARD_FRAME]
    jmp       eax
.LTranslatorGuardReturn:
    pop       ebx
    leave
    ret

/*---------------------------------------------------------------------------
  void __cdecl ExMsvcrtCallUnexpected(const EX_ES_TYPE_LIST *specification)

  A C++ function with one try block (state 0) and a catch(...) clause of
  /EHs code, its registration node at [ebp-0x0C] and the stack pointer for
  a continuation at [ebp-0x10], as Visual C++ lays it out:
      try { unexpected(); }
      catch (...) { record the specification; throw; }
      terminate();
---------------------------------------------------------------------------*/
    .section  .rdata,"dr"
    .p2align  2
.LCallUnexpectedHandlers:                     /* HandlerType[1]               */
    .long     0x40                            /* catch (...), C++ only        */
    .long     0                               /* no type                      */
    .long     0                               /* no catch object              */
    .long     .LCallUnexpectedCatch
.LCallUnexpectedTryBlocks:                    /* TryBlockMapEntry[1]          */
    .long     0                               /* tryLow                       */
    .long     0                               /* tryHigh                      */
    .long     1                               /* catchHigh                    */
    .long     1                               /* one catch                    */
    .long     .LCallUnexpectedHandlers
.LCallUnexpectedUnwindMap:                    /* UnwindMapEntry[2]            */
    .long     -1, 0
    .long     -1, 0
.LCallUnexpectedFuncInfo:                     /* Vista's 0x708708C8           */
    .long     0x19930522                      /* magic number                 */
    .long     2                               /* states                       */
    .long     .LCallUnexpectedUnwindMap
    .long     1                               /* try blocks                   */
    .long     .LCallUnexpectedTryBlocks
    .long     0, 0                            /* no IP-to-state map           */
    .long     0                               /* no exception specification   */
    .long     1                               /* /EHs                         */

    .text
_ExMsvcrtCallUnexpectedFrameHandler:
    mov       eax, offset .LCallUnexpectedFuncInfo
    jmp       _ExMsvcrt__CxxFrameHandler3

    .globl    _ExMsvcrtCallUnexpected
_ExMsvcrtCallUnexpected:
    push      ebp                             /* 708B2CA2 */
    mov       ebp, esp
    push      -1                              /* [ebp-0x04] state             */
    mov       eax, offset _ExMsvcrtCallUnexpectedFrameHandler
    push      eax                             /* [ebp-0x08] the frame handler */
    push      dword ptr fs:[0]                /* [ebp-0x0C] next              */
    mov       dword ptr fs:[0], esp
    push      ecx                             /* [ebp-0x10] continuation ESP  */
    push      ebx
    push      esi
    push      edi
    mov       dword ptr [ebp - 0x10], esp
    call      _ExMsvcrtBeginUnexpected        /* none pending                 */
    mov       dword ptr [ebp - 4], 0          /* try {                        */
    call      dword ptr [__imp_?unexpected@@YAXXZ]
    mov       dword ptr [ebp - 4], -1         /* }                            */
    jmp       dword ptr [__imp_?terminate@@YAXXZ]

.LCallUnexpectedCatch:                        /* 708B2CDD: EBP = the frame's  */
    push      dword ptr [ebp + 0x08]          /* the specification            */
    call      _ExMsvcrtRecordExceptionSpecification
    pop       ecx
    push      0
    push      0
    call      dword ptr [__imp___CxxThrowException@8]   /* throw;           */
    int3
