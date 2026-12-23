/*===========================================================================
  vistaehtest_seh4.S -- the structured-exception frames of VISTAEHT.EXE
  (vistaehtest.c), laid out exactly as Visual C++ 2005 and later lay out a
  function with __try blocks (the EH4 frame of __SEH_prolog4):

      [ebp-0x04] try level             -2 outside every __try
      [ebp-0x08] scope table           XORed with __security_cookie
      [ebp-0x0C] _except_handler4      the program's handler
      [ebp-0x10] next registration     fs:[0] points here
      [ebp-0x14] EXCEPTION_POINTERS *  set by the handler for the filters
      [ebp-0x18] ESP of the frame      reloaded by an __except block
      [ebp-0x1C] [ebp-0x20] ...        locals
      ...        EBX ESI EDI, then the EH cookie (EBP XOR __security_cookie)

  The scope table starts with the cookie offsets (GS cookie or -2, EH
  cookie, each relative to EBP), then a record per __try: enclosing level,
  filter (NULL for a __finally) and handler. Filters and __finally blocks
  are entered with EBP = the frame's (EAX = the answer of a filter); an
  __except block is jumped to with EBP = the frame's and reloads ESP.

  (clang's EH4 output measures the EH cookie from the frame's real EBP
  while the handler measures from the registration, which clang places
  lower when it saves registers first -- so these frames are written by
  hand, in Microsoft's layout, which Vista's handler validates.)

      Seh4Except                __except whose filter takes the exception;
                                returns the code the filter saw
      Seh4FinallyUnwind         a __finally inside the __try of an __except
                                runs first: returns 3 (finally, then block)
      Seh4ContinueExecution     a filter answering -1: returns 0x11 (the
                                code after RaiseException ran, one filter
                                call, the block never)
      Seh4ContinueSearch        an inner filter answering 0, the outer __except
                                takes it: returns 1
      Seh4GlobalUnwind          the __finally of a function in between runs
                                before the __except block: returns 0x11
      Seh4ExceptionInformation  a filter reading EXCEPTION_POINTERS: returns
                                1 when the code and both arguments were seen
      Seh4CxxObject             a C++ throw taken by __except: returns the
                                exception code (the object is destroyed)
      Seh4WithGsCookie          Seh4Except in a frame with a /GS cookie too
      Seh4CorruptEhCookie       the EH cookie overwritten before raising: the
                                handler's check ends the process (never returns)

  Assembled by clang (Intel syntax, C preprocessor).
===========================================================================*/

    .def      @feat.00
    .scl      3
    .type     0
    .endef
    .globl    @feat.00
    .set      @feat.00, 1

    .intel_syntax noprefix

#define CODE_EXCEPT         0xE0001001
#define CODE_FINALLY        0xE0001002
#define CODE_CONTINUE       0xE0001003
#define CODE_SEARCH         0xE0001004
#define CODE_GLOBAL         0xE0001005
#define CODE_INFORMATION    0xE0001006
#define CODE_GS             0xE0001007
#define CODE_CORRUPT        0xE0001008

#define TRY_LEVEL           (-0x04)
#define ENCODED_SCOPE_TABLE (-0x08)
#define NEXT_REGISTRATION   (-0x10)
#define EXCEPTION_POINTERS  (-0x14)
#define SAVED_ESP           (-0x18)
#define RESULT              (-0x1C)
#define SCRATCH             (-0x20)
#define GS_COOKIE           (-0x24)      /* in the frames that have one */
#define TOPMOST_TRY_LEVEL   (-2)
#define NO_GS_COOKIE        (-2)

/* 0x14 bytes of locals: the EH cookie lands at EBP - 0x10 - 0x14 - 0x0C
   (EBX ESI EDI) - 4. */
#define LOCALS_SIZE         0x14
#define EH_COOKIE           (-0x34)

/* The frame of every function below (no arguments, cdecl). */
#define SEH4_PROLOGUE(scopeTable)                                    \
    push      ebp                                                   ;\
    mov       ebp, esp                                              ;\
    push      TOPMOST_TRY_LEVEL                                     ;\
    mov       eax, offset scopeTable                                ;\
    push      eax                                                   ;\
    mov       eax, offset __except_handler4                         ;\
    push      eax                                                   ;\
    push      dword ptr fs:[0]                                      ;\
    sub       esp, LOCALS_SIZE                                      ;\
    push      ebx                                                   ;\
    push      esi                                                   ;\
    push      edi                                                   ;\
    mov       eax, dword ptr [___security_cookie]                   ;\
    xor       dword ptr [ebp + ENCODED_SCOPE_TABLE], eax            ;\
    xor       eax, ebp                                              ;\
    push      eax                                                   ;\
    lea       eax, [ebp + NEXT_REGISTRATION]                        ;\
    mov       dword ptr fs:[0], eax                                 ;\
    mov       dword ptr [ebp + SAVED_ESP], esp                      ;\
    mov       dword ptr [ebp + RESULT], 0                           ;\
    mov       dword ptr [ebp + SCRATCH], 0

/* EAX = the result; the frame unlinked and left. */
#define SEH4_EPILOGUE                                                \
    mov       eax, dword ptr [ebp + RESULT]                         ;\
    mov       ecx, dword ptr [ebp + NEXT_REGISTRATION]              ;\
    mov       dword ptr fs:[0], ecx                                 ;\
    pop       ecx                                                   ;\
    pop       edi                                                   ;\
    pop       esi                                                   ;\
    pop       ebx                                                   ;\
    leave                                                           ;\
    ret

/* RaiseException(code, flags, count, arguments) */
#define RAISE(code, flags, count, arguments)                         \
    mov       eax, arguments                                        ;\
    push      eax                                                   ;\
    push      count                                                 ;\
    push      flags                                                 ;\
    push      code                                                  ;\
    call      dword ptr [__imp__RaiseException@16]

/* A filter: EAX = the exception's code, its record in EDX. */
#define FILTER_LOAD_CODE                                             \
    mov       edx, dword ptr [ebp + EXCEPTION_POINTERS]             ;\
    mov       edx, dword ptr [edx]                                  ;\
    mov       eax, dword ptr [edx]

/* A filter's answer: 1 when EAX holds code, else 0. */
#define FILTER_ANSWER_IF(code)                                       \
    xor       ecx, ecx                                              ;\
    cmp       eax, code                                             ;\
    sete      cl                                                    ;\
    mov       eax, ecx                                              ;\
    ret

    .data
    .p2align  2
    .globl    _g_seh4InnerBlockRan
_g_seh4InnerBlockRan:
    .long     0
    .globl    _g_seh4MiddleFinallyRan
_g_seh4MiddleFinallyRan:
    .long     0
.LInformationArguments:
    .long     0x12345678, 0x9ABCDEF0

    .section  .rdata,"dr"
    .p2align  2
.LExceptScope:
    .long     NO_GS_COOKIE, 0, EH_COOKIE, 0
    .long     TOPMOST_TRY_LEVEL, .LExceptFilter, .LExceptBlock
.LFinallyScope:
    .long     NO_GS_COOKIE, 0, EH_COOKIE, 0
    .long     TOPMOST_TRY_LEVEL, .LFinallyOuterFilter, .LFinallyOuterBlock
    .long     0, 0, .LFinallyInnerFinally
.LContinueScope:
    .long     NO_GS_COOKIE, 0, EH_COOKIE, 0
    .long     TOPMOST_TRY_LEVEL, .LContinueFilter, .LContinueBlock
.LSearchInnerScope:
    .long     NO_GS_COOKIE, 0, EH_COOKIE, 0
    .long     TOPMOST_TRY_LEVEL, .LSearchInnerFilter, .LSearchInnerBlock
.LSearchOuterScope:
    .long     NO_GS_COOKIE, 0, EH_COOKIE, 0
    .long     TOPMOST_TRY_LEVEL, .LSearchOuterFilter, .LSearchOuterBlock
.LMiddleScope:
    .long     NO_GS_COOKIE, 0, EH_COOKIE, 0
    .long     TOPMOST_TRY_LEVEL, 0, .LMiddleFinally
.LGlobalScope:
    .long     NO_GS_COOKIE, 0, EH_COOKIE, 0
    .long     TOPMOST_TRY_LEVEL, .LGlobalFilter, .LGlobalBlock
.LInformationScope:
    .long     NO_GS_COOKIE, 0, EH_COOKIE, 0
    .long     TOPMOST_TRY_LEVEL, .LInformationFilter, .LInformationBlock
.LCxxScope:
    .long     NO_GS_COOKIE, 0, EH_COOKIE, 0
    .long     TOPMOST_TRY_LEVEL, .LCxxFilter, .LCxxBlock
.LGsScope:
    .long     GS_COOKIE, 0, EH_COOKIE, 0
    .long     TOPMOST_TRY_LEVEL, .LGsFilter, .LGsBlock
.LCorruptScope:
    .long     NO_GS_COOKIE, 0, EH_COOKIE, 0
    .long     TOPMOST_TRY_LEVEL, .LCorruptFilter, .LCorruptBlock

    .text

/*---------------------------------------------------------------------------
  __try { RaiseException(CODE_EXCEPT) } __except (code == CODE_EXCEPT)
---------------------------------------------------------------------------*/
    .globl    _Seh4Except
_Seh4Except:
    SEH4_PROLOGUE(.LExceptScope)
    mov       dword ptr [ebp + TRY_LEVEL], 0
    RAISE(CODE_EXCEPT, 0, 0, 0)
    mov       dword ptr [ebp + TRY_LEVEL], TOPMOST_TRY_LEVEL
    jmp       .LExceptDone
.LExceptFilter:
    FILTER_LOAD_CODE
    mov       dword ptr [ebp + SCRATCH], eax  /* GetExceptionCode() for the block */
    FILTER_ANSWER_IF(CODE_EXCEPT)
.LExceptBlock:
    mov       esp, dword ptr [ebp + SAVED_ESP]
    mov       eax, dword ptr [ebp + SCRATCH]
    mov       dword ptr [ebp + RESULT], eax
    mov       dword ptr [ebp + TRY_LEVEL], TOPMOST_TRY_LEVEL
.LExceptDone:
    SEH4_EPILOGUE

/*---------------------------------------------------------------------------
  __try { __try { RaiseException } __finally { result |= 1 } }
  __except (code == CODE_FINALLY) { if (result & 1) result |= 2 }
---------------------------------------------------------------------------*/
    .globl    _Seh4FinallyUnwind
_Seh4FinallyUnwind:
    SEH4_PROLOGUE(.LFinallyScope)
    mov       dword ptr [ebp + TRY_LEVEL], 0
    mov       dword ptr [ebp + TRY_LEVEL], 1
    RAISE(CODE_FINALLY, 0, 0, 0)
    mov       dword ptr [ebp + TRY_LEVEL], 0
    call      .LFinallyInnerFinally           /* the normal way out          */
    mov       dword ptr [ebp + TRY_LEVEL], TOPMOST_TRY_LEVEL
    jmp       .LFinallyDone
.LFinallyInnerFinally:
    or        dword ptr [ebp + RESULT], 1
    ret
.LFinallyOuterFilter:
    FILTER_LOAD_CODE
    FILTER_ANSWER_IF(CODE_FINALLY)
.LFinallyOuterBlock:
    mov       esp, dword ptr [ebp + SAVED_ESP]
    test      dword ptr [ebp + RESULT], 1
    je        .LFinallyBlockEnd
    or        dword ptr [ebp + RESULT], 2
.LFinallyBlockEnd:
    mov       dword ptr [ebp + TRY_LEVEL], TOPMOST_TRY_LEVEL
.LFinallyDone:
    SEH4_EPILOGUE

/*---------------------------------------------------------------------------
  __try { RaiseException; result |= 1 } __except (calls++, -1) { result = -1 }
  -> result | calls << 4
---------------------------------------------------------------------------*/
    .globl    _Seh4ContinueExecution
_Seh4ContinueExecution:
    SEH4_PROLOGUE(.LContinueScope)
    mov       dword ptr [ebp + TRY_LEVEL], 0
    RAISE(CODE_CONTINUE, 0, 0, 0)
    or        dword ptr [ebp + RESULT], 1
    mov       dword ptr [ebp + TRY_LEVEL], TOPMOST_TRY_LEVEL
    jmp       .LContinueDone
.LContinueFilter:
    add       dword ptr [ebp + SCRATCH], 0x10 /* one more filter call        */
    mov       eax, -1                         /* EXCEPTION_CONTINUE_EXECUTION */
    ret
.LContinueBlock:
    mov       esp, dword ptr [ebp + SAVED_ESP]
    mov       dword ptr [ebp + RESULT], -1
    mov       dword ptr [ebp + TRY_LEVEL], TOPMOST_TRY_LEVEL
.LContinueDone:
    mov       eax, dword ptr [ebp + SCRATCH]
    or        dword ptr [ebp + RESULT], eax
    SEH4_EPILOGUE

/*---------------------------------------------------------------------------
  outer: __try { inner() } __except (code == CODE_SEARCH) { result |= 1 }
  inner: __try { RaiseException } __except (0) { g_seh4InnerBlockRan = 1 }
---------------------------------------------------------------------------*/
.LSearchInner:
    SEH4_PROLOGUE(.LSearchInnerScope)
    mov       dword ptr [ebp + TRY_LEVEL], 0
    RAISE(CODE_SEARCH, 0, 0, 0)
    mov       dword ptr [ebp + TRY_LEVEL], TOPMOST_TRY_LEVEL
    jmp       .LSearchInnerDone
.LSearchInnerFilter:
    xor       eax, eax                        /* EXCEPTION_CONTINUE_SEARCH    */
    ret
.LSearchInnerBlock:
    mov       esp, dword ptr [ebp + SAVED_ESP]
    mov       dword ptr [_g_seh4InnerBlockRan], 1
    mov       dword ptr [ebp + TRY_LEVEL], TOPMOST_TRY_LEVEL
.LSearchInnerDone:
    SEH4_EPILOGUE

    .globl    _Seh4ContinueSearch
_Seh4ContinueSearch:
    SEH4_PROLOGUE(.LSearchOuterScope)
    mov       dword ptr [ebp + TRY_LEVEL], 0
    call      .LSearchInner
    mov       dword ptr [ebp + TRY_LEVEL], TOPMOST_TRY_LEVEL
    jmp       .LSearchOuterDone
.LSearchOuterFilter:
    FILTER_LOAD_CODE
    FILTER_ANSWER_IF(CODE_SEARCH)
.LSearchOuterBlock:
    mov       esp, dword ptr [ebp + SAVED_ESP]
    or        dword ptr [ebp + RESULT], 1
    mov       dword ptr [ebp + TRY_LEVEL], TOPMOST_TRY_LEVEL
.LSearchOuterDone:
    mov       eax, dword ptr [_g_seh4InnerBlockRan]
    shl       eax, 4
    or        dword ptr [ebp + RESULT], eax
    SEH4_EPILOGUE

/*---------------------------------------------------------------------------
  outer:  __try { middle() } __except (code == CODE_GLOBAL)
              { result = 1 | g_seh4MiddleFinallyRan << 4 }
  middle: __try { RaiseException } __finally { g_seh4MiddleFinallyRan = 1 }
---------------------------------------------------------------------------*/
.LMiddle:
    SEH4_PROLOGUE(.LMiddleScope)
    mov       dword ptr [ebp + TRY_LEVEL], 0
    RAISE(CODE_GLOBAL, 0, 0, 0)
    mov       dword ptr [ebp + TRY_LEVEL], TOPMOST_TRY_LEVEL
    call      .LMiddleFinally
    SEH4_EPILOGUE
.LMiddleFinally:
    mov       dword ptr [_g_seh4MiddleFinallyRan], 1
    ret

    .globl    _Seh4GlobalUnwind
_Seh4GlobalUnwind:
    SEH4_PROLOGUE(.LGlobalScope)
    mov       dword ptr [_g_seh4MiddleFinallyRan], 0
    mov       dword ptr [ebp + TRY_LEVEL], 0
    call      .LMiddle
    mov       dword ptr [ebp + TRY_LEVEL], TOPMOST_TRY_LEVEL
    jmp       .LGlobalDone
.LGlobalFilter:
    FILTER_LOAD_CODE
    FILTER_ANSWER_IF(CODE_GLOBAL)
.LGlobalBlock:
    mov       esp, dword ptr [ebp + SAVED_ESP]
    mov       eax, dword ptr [_g_seh4MiddleFinallyRan]
    shl       eax, 4
    or        eax, 1
    mov       dword ptr [ebp + RESULT], eax
    mov       dword ptr [ebp + TRY_LEVEL], TOPMOST_TRY_LEVEL
.LGlobalDone:
    SEH4_EPILOGUE

/*---------------------------------------------------------------------------
  __try { RaiseException(CODE_INFORMATION, 0, 2, arguments) }
  __except (inspect GetExceptionInformation()) -> 1 when all was seen
---------------------------------------------------------------------------*/
    .globl    _Seh4ExceptionInformation
_Seh4ExceptionInformation:
    SEH4_PROLOGUE(.LInformationScope)
    mov       dword ptr [ebp + TRY_LEVEL], 0
    RAISE(CODE_INFORMATION, 0, 2, offset .LInformationArguments)
    mov       dword ptr [ebp + TRY_LEVEL], TOPMOST_TRY_LEVEL
    jmp       .LInformationDone
.LInformationFilter:
    FILTER_LOAD_CODE                          /* EDX: the record             */
    cmp       eax, CODE_INFORMATION
    jne       .LInformationNotOurs
    cmp       dword ptr [edx + 0x10], 2       /* NumberParameters            */
    jne       .LInformationTake
    cmp       dword ptr [edx + 0x14], 0x12345678
    jne       .LInformationTake
    cmp       dword ptr [edx + 0x18], 0x9ABCDEF0
    jne       .LInformationTake
    mov       dword ptr [ebp + SCRATCH], 1    /* everything as raised        */
.LInformationTake:
    mov       eax, 1
    ret
.LInformationNotOurs:
    xor       eax, eax
    ret
.LInformationBlock:
    mov       esp, dword ptr [ebp + SAVED_ESP]
    mov       eax, dword ptr [ebp + SCRATCH]
    mov       dword ptr [ebp + RESULT], eax
    mov       dword ptr [ebp + TRY_LEVEL], TOPMOST_TRY_LEVEL
.LInformationDone:
    SEH4_EPILOGUE

/*---------------------------------------------------------------------------
  __try { ThrowCountedForSeh() } __except (1) -> the exception code
---------------------------------------------------------------------------*/
    .globl    _Seh4CxxObject
_Seh4CxxObject:
    SEH4_PROLOGUE(.LCxxScope)
    mov       dword ptr [ebp + TRY_LEVEL], 0
    call      _ThrowCountedForSeh
    mov       dword ptr [ebp + TRY_LEVEL], TOPMOST_TRY_LEVEL
    jmp       .LCxxDone
.LCxxFilter:
    FILTER_LOAD_CODE
    mov       dword ptr [ebp + SCRATCH], eax
    mov       eax, 1
    ret
.LCxxBlock:
    mov       esp, dword ptr [ebp + SAVED_ESP]
    mov       eax, dword ptr [ebp + SCRATCH]
    mov       dword ptr [ebp + RESULT], eax
    mov       dword ptr [ebp + TRY_LEVEL], TOPMOST_TRY_LEVEL
.LCxxDone:
    SEH4_EPILOGUE

/*---------------------------------------------------------------------------
  Seh4Except in a frame with a /GS cookie (EBP XOR __security_cookie at
  GS_COOKIE), which the handler checks as well.
---------------------------------------------------------------------------*/
    .globl    _Seh4WithGsCookie
_Seh4WithGsCookie:
    SEH4_PROLOGUE(.LGsScope)
    mov       eax, dword ptr [___security_cookie]
    xor       eax, ebp
    mov       dword ptr [ebp + GS_COOKIE], eax
    mov       dword ptr [ebp + TRY_LEVEL], 0
    RAISE(CODE_GS, 0, 0, 0)
    mov       dword ptr [ebp + TRY_LEVEL], TOPMOST_TRY_LEVEL
    jmp       .LGsDone
.LGsFilter:
    FILTER_LOAD_CODE
    mov       dword ptr [ebp + SCRATCH], eax
    FILTER_ANSWER_IF(CODE_GS)
.LGsBlock:
    mov       esp, dword ptr [ebp + SAVED_ESP]
    mov       eax, dword ptr [ebp + SCRATCH]
    mov       dword ptr [ebp + RESULT], eax
    mov       dword ptr [ebp + TRY_LEVEL], TOPMOST_TRY_LEVEL
.LGsDone:
    SEH4_EPILOGUE

/*---------------------------------------------------------------------------
  The EH cookie overwritten, then an exception: the handler's first cookie
  check fails and the program's __security_check_cookie ends the process.
---------------------------------------------------------------------------*/
    .globl    _Seh4CorruptEhCookie
_Seh4CorruptEhCookie:
    SEH4_PROLOGUE(.LCorruptScope)
    xor       dword ptr [ebp + EH_COOKIE], 0x00010000
    mov       dword ptr [ebp + TRY_LEVEL], 0
    RAISE(CODE_CORRUPT, 0, 0, 0)
    mov       dword ptr [ebp + TRY_LEVEL], TOPMOST_TRY_LEVEL
    jmp       .LCorruptDone
.LCorruptFilter:
    mov       eax, 1
    ret
.LCorruptBlock:
    mov       esp, dword ptr [ebp + SAVED_ESP]
    mov       dword ptr [ebp + RESULT], -1    /* must not get here          */
    mov       dword ptr [ebp + TRY_LEVEL], TOPMOST_TRY_LEVEL
.LCorruptDone:
    SEH4_EPILOGUE
