/*===========================================================================
  exmsvcrt_eh4.S -- the assembly half of Windows Vista's structured
  exception handler for Visual C++ 2005 frames (_except_handler4_common,
  exmsvcrt_eh4.c): the routines that call filters, __finally blocks and
  __except blocks with the frame pointer of their function in EBP, and the
  local unwind. Instruction for instruction Vista SP2's msvcrt.dll (the
  addresses in the comments), with ExMsvcrt's names.

  Assembled by clang (Intel syntax, C preprocessor).

    @_EH4_CallFilterFunc@8 (0x7088512D)    filter(EBP = frame), registers cleared
    @_EH4_TransferToHandler@8 (0x70885144) jumps to the __except block
    @_EH4_GlobalUnwind@4 (0x7088515D)      RtlUnwind to the registration
    @_EH4_LocalUnwind@16 (0x7087E4F7)      _local_unwind4 with EBP = frame
    _local_unwind4 (0x708853B4, exported)  runs the __finally blocks from the
                                           current try level out to a target,
                                           under its own registration
    _unwind_handler4 (0x7088D58C)          that registration's handler: an
                                           unwind passing it finishes the
                                           local unwind first (a collided
                                           unwind)
    _seh_longjmp_unwind4 (0x7088D5D2, exported)
                                           longjmp's local unwind for a frame
                                           that called setjmp (_setjmp3 kept
                                           the registration, try level and
                                           cookie address in the jmp_buf)

  The local unwind's registration carries ExMsvcrt's guard cookie XORed
  with its address, as Vista's carries its own __security_cookie.
===========================================================================*/

    .def      @feat.00
    .scl      3
    .type     0
    .endef
    .globl    @feat.00
    .set      @feat.00, 1

    .intel_syntax noprefix

/* EH4_EXCEPTION_REGISTRATION_RECORD, from its SubRecord (what fs:[0] holds) */
#define EH4_ENCODED_SCOPE_TABLE     0x08
#define EH4_TRY_LEVEL               0x0C
#define EH4_TOPMOST_TRY_LEVEL       (-2)

/* EH4_SCOPETABLE: four cookie offsets, then {enclosing, filter, handler} */
#define SCOPE_RECORDS               0x10
#define SCOPE_RECORD_FILTER         0x04
#define SCOPE_RECORD_HANDLER        0x08

/* _local_unwind4's registration: next, _unwind_handler4, cookie ^ node,
   target level, establisher frame, cookie address, the caller's EBP */
#define UNWIND_NODE_COOKIE          0x08
#define UNWIND_NODE_TARGET_LEVEL    0x0C
#define UNWIND_NODE_FRAME           0x10
#define UNWIND_NODE_COOKIE_POINTER  0x14
#define UNWIND_NODE_SAVED_EBP       0x18

/* _JUMP_BUFFER fields _seh_longjmp_unwind4 reads */
#define JUMP_BUFFER_EBP             0x00
#define JUMP_BUFFER_REGISTRATION    0x18
#define JUMP_BUFFER_TRY_LEVEL       0x1C
#define JUMP_BUFFER_COOKIE_POINTER  0x28     /* UnwindData[0] */

#define RECORD_FLAGS                0x04
#define RECORD_UNWINDING_FLAGS      0x06     /* EXCEPTION_UNWINDING | _EXIT_UNWIND */
#define NLG_FINALLY_ENTER           0x101
#define NLG_HANDLER_ENTER           0x001
#define DISPOSITION_CONTINUE_SEARCH 1
#define DISPOSITION_COLLIDED_UNWIND 3

    .def      _ExMsvcrtUnwindHandler4
    .scl      2
    .type     32
    .endef
    .safeseh  _ExMsvcrtUnwindHandler4

    .text

/*---------------------------------------------------------------------------
  LONG __fastcall ExMsvcrtEh4CallFilterFunc(filter, framePointer)
---------------------------------------------------------------------------*/
    .globl    @ExMsvcrtEh4CallFilterFunc@8
@ExMsvcrtEh4CallFilterFunc@8:
    push      ebp                             /* 7088512D */
    push      esi
    push      edi
    push      ebx
    mov       ebp, edx                        /* the function's frame         */
    xor       eax, eax
    xor       ebx, ebx
    xor       edx, edx
    xor       esi, esi
    xor       edi, edi
    call      ecx                             /* the filter                   */
    pop       ebx
    pop       edi
    pop       esi
    pop       ebp
    ret

/*---------------------------------------------------------------------------
  void __fastcall ExMsvcrtEh4TransferToHandler(handler, framePointer)
---------------------------------------------------------------------------*/
    .globl    @ExMsvcrtEh4TransferToHandler@8
@ExMsvcrtEh4TransferToHandler@8:
    mov       ebp, edx                        /* 70885144: the function's frame */
    mov       esi, ecx
    mov       eax, ecx
    push      NLG_HANDLER_ENTER
    call      _ExMsvcrtNlgNotify
    xor       eax, eax
    xor       ebx, ebx
    xor       ecx, ecx
    xor       edx, edx
    xor       edi, edi
    jmp       esi                             /* the __except block (reloads ESP) */

/*---------------------------------------------------------------------------
  void __fastcall ExMsvcrtEh4GlobalUnwind(registration)
---------------------------------------------------------------------------*/
    .globl    @ExMsvcrtEh4GlobalUnwind@4
@ExMsvcrtEh4GlobalUnwind@4:
    push      ebp                             /* 7088515D */
    mov       ebp, esp
    push      ebx
    push      esi
    push      edi
    push      0                               /* return value                 */
    push      0                               /* exception record             */
    mov       eax, offset .LGlobalUnwindReturn
    push      eax                             /* target IP                    */
    push      ecx                             /* target frame                 */
    call      dword ptr [__imp__RtlUnwind@16]
.LGlobalUnwindReturn:
    pop       edi
    pop       esi
    pop       ebx
    pop       ebp
    ret

/*---------------------------------------------------------------------------
  void __fastcall ExMsvcrtEh4LocalUnwind(registration, targetLevel,
                                         framePointer, cookiePointer)
---------------------------------------------------------------------------*/
    .globl    @ExMsvcrtEh4LocalUnwind@16
@ExMsvcrtEh4LocalUnwind@16:
    push      ebp                             /* 7087E4F7 */
    mov       ebp, dword ptr [esp + 8]        /* the function's frame         */
    push      edx                             /* target level                 */
    push      ecx                             /* registration                 */
    push      dword ptr [esp + 0x14]          /* cookie address               */
    call      _ExMsvcrt_local_unwind4
    add       esp, 0x0C
    pop       ebp
    ret       8

/*---------------------------------------------------------------------------
  void __cdecl _local_unwind4(cookiePointer, registration, targetLevel):
  the __finally blocks of the try levels above targetLevel, innermost
  first, each with the try level already set to its enclosing level.
---------------------------------------------------------------------------*/
    .globl    _ExMsvcrt_local_unwind4
_ExMsvcrt_local_unwind4:
    push      ebx                             /* 708853B4 */
    push      esi
    push      edi
    mov       edx, dword ptr [esp + 0x10]     /* cookie address               */
    mov       eax, dword ptr [esp + 0x14]     /* registration                 */
    mov       ecx, dword ptr [esp + 0x18]     /* target level                 */
    push      ebp
    push      edx
    push      eax
    push      ecx
    push      ecx                             /* (the cookie's place)         */
    mov       eax, offset _ExMsvcrtUnwindHandler4
    push      eax
    push      dword ptr fs:[0]
    mov       eax, dword ptr [_g_exMsvcrtGuardCookie]
    xor       eax, esp
    mov       dword ptr [esp + UNWIND_NODE_COOKIE], eax
    mov       dword ptr fs:[0], esp           /* linked                       */
.LLocalUnwindNext:
    mov       eax, dword ptr [esp + 0x30]     /* registration                 */
    mov       ebx, dword ptr [eax + EH4_ENCODED_SCOPE_TABLE]
    mov       ecx, dword ptr [esp + 0x2C]
    xor       ebx, dword ptr [ecx]            /* the scope table              */
    mov       esi, dword ptr [eax + EH4_TRY_LEVEL]
    cmp       esi, EH4_TOPMOST_TRY_LEVEL
    je        .LLocalUnwindDone
    mov       edx, dword ptr [esp + 0x34]     /* target level                 */
    cmp       edx, EH4_TOPMOST_TRY_LEVEL
    jne       .LCompareWithTarget
.LUnwindOneLevel:
    lea       esi, [esi + esi*2]
    lea       ebx, [ebx + esi*4 + SCOPE_RECORDS]
    mov       ecx, dword ptr [ebx]
    mov       dword ptr [eax + EH4_TRY_LEVEL], ecx   /* the enclosing level   */
    cmp       dword ptr [ebx + SCOPE_RECORD_FILTER], 0
    jne       .LLocalUnwindNext               /* an __except: nothing to run  */
    push      NLG_FINALLY_ENTER
    mov       eax, dword ptr [ebx + SCOPE_RECORD_HANDLER]
    call      _ExMsvcrtNlgNotify
    mov       ecx, 1                          /* abnormal termination         */
    mov       eax, dword ptr [ebx + SCOPE_RECORD_HANDLER]
    call      _ExMsvcrtNlgCall                /* the __finally block          */
    jmp       .LLocalUnwindNext
.LCompareWithTarget:
    cmp       esi, edx
    ja        .LUnwindOneLevel
.LLocalUnwindDone:
    pop       dword ptr fs:[0]                /* unlinked                     */
    add       esp, 0x18
    pop       edi
    pop       esi
    pop       ebx
    ret

/*---------------------------------------------------------------------------
  _unwind_handler4(record, node, context, dispatcher context): an unwind
  that reaches a local unwind in progress finishes it, and reports the
  collision (its dispatcher context set to this node).
---------------------------------------------------------------------------*/
    .globl    _ExMsvcrtUnwindHandler4
_ExMsvcrtUnwindHandler4:
    mov       ecx, dword ptr [esp + 4]        /* 7088D58C: the record         */
    test      dword ptr [ecx + RECORD_FLAGS], RECORD_UNWINDING_FLAGS
    mov       eax, DISPOSITION_CONTINUE_SEARCH
    je        .LUnwindHandlerReturn
    mov       eax, dword ptr [esp + 8]        /* the node                     */
    mov       ecx, dword ptr [eax + UNWIND_NODE_COOKIE]
    xor       ecx, eax
    call      @ExMsvcrtCheckGuardCookie@4
    push      ebp
    mov       ebp, dword ptr [eax + UNWIND_NODE_SAVED_EBP]
    push      dword ptr [eax + UNWIND_NODE_TARGET_LEVEL]
    push      dword ptr [eax + UNWIND_NODE_FRAME]
    push      dword ptr [eax + UNWIND_NODE_COOKIE_POINTER]
    call      _ExMsvcrt_local_unwind4
    add       esp, 0x0C
    pop       ebp
    mov       eax, dword ptr [esp + 8]
    mov       edx, dword ptr [esp + 0x10]
    mov       dword ptr [edx], eax            /* the collided-with node       */
    mov       eax, DISPOSITION_COLLIDED_UNWIND
.LUnwindHandlerReturn:
    ret

/*---------------------------------------------------------------------------
  void __stdcall _seh_longjmp_unwind4(jmp_buf *)
---------------------------------------------------------------------------*/
    .globl    _ExMsvcrt_seh_longjmp_unwind4
_ExMsvcrt_seh_longjmp_unwind4:
    push      ebp                             /* 7088D5D2 */
    mov       ecx, dword ptr [esp + 8]        /* the jmp_buf                  */
    mov       ebp, dword ptr [ecx + JUMP_BUFFER_EBP]
    push      dword ptr [ecx + JUMP_BUFFER_TRY_LEVEL]
    push      dword ptr [ecx + JUMP_BUFFER_REGISTRATION]
    push      dword ptr [ecx + JUMP_BUFFER_COOKIE_POINTER]
    call      _ExMsvcrt_local_unwind4
    add       esp, 0x0C
    pop       ebp
    ret       4
