/*===========================================================================
  vistaehtest_es.S -- two functions of VISTAEHT.EXE with an exception
  specification checked at run time, as Visual C++ 2003 builds them with
  /d1ESrt (no current compiler emits these): FuncInfo magic 0x19930521 with
  an ESTypeList, the registration's handler jumping to msvcrt.dll's
  __CxxFrameHandler2 (on Windows 2000, the augmented msvcrt's forwarder to
  ExMsvcrt).

      void EsViolatorBadException(void) throw(std::bad_exception)
      void EsViolatorAllowsInt(void) throw(int)

  Each calls ThrowWidget (vistaehtest_cxx.cpp), which throws a Widget --
  something neither specification allows -- so the handler calls
  unexpected() for them.

  Assembled by clang (Intel syntax, C preprocessor).
===========================================================================*/

    .def      @feat.00
    .scl      3
    .type     0
    .endef
    .globl    @feat.00
    .set      @feat.00, 1

    .intel_syntax noprefix

    .def      _EsBadExceptionFrameHandler
    .scl      3
    .type     32
    .endef
    .def      _EsAllowsIntFrameHandler
    .scl      3
    .type     32
    .endef
    .safeseh  _EsBadExceptionFrameHandler
    .safeseh  _EsAllowsIntFrameHandler

/* The type descriptors the C++ part's catch clauses make clang emit. */
#define BAD_EXCEPTION_TYPE  "??_R0?AVbad_exception@std@@@8"
#define INT_TYPE            "??_R0H@8"

    .section  .rdata,"dr"
    .p2align  2
.LBadExceptionSpecTypes:                      /* HandlerType[1] */
    .long     0, BAD_EXCEPTION_TYPE, 0, 0
.LBadExceptionSpec:                           /* ESTypeList     */
    .long     1, .LBadExceptionSpecTypes
.LBadExceptionFuncInfo:                       /* FuncInfo       */
    .long     0x19930521                      /* magic: with an exception specification */
    .long     0                               /* no states                */
    .long     0                               /* no unwind map            */
    .long     0, 0                            /* no try blocks            */
    .long     0, 0                            /* no IP-to-state map       */
    .long     .LBadExceptionSpec

.LIntSpecTypes:
    .long     0, INT_TYPE, 0, 0
.LIntSpec:
    .long     1, .LIntSpecTypes
.LIntFuncInfo:
    .long     0x19930521
    .long     0
    .long     0
    .long     0, 0
    .long     0, 0
    .long     .LIntSpec

    .text
_EsBadExceptionFrameHandler:
    mov       eax, offset .LBadExceptionFuncInfo
    jmp       dword ptr [__imp____CxxFrameHandler2]

_EsAllowsIntFrameHandler:
    mov       eax, offset .LIntFuncInfo
    jmp       dword ptr [__imp____CxxFrameHandler2]

/* A function of this shape: registration node at [ebp-0x0C], state -1 at
   [ebp-4], the continuation stack pointer at [ebp-0x10]. */
#define SPECIFIED_FUNCTION(name, handler)                    \
    .globl    name                                          ;\
name:                                                       ;\
    push      ebp                                           ;\
    mov       ebp, esp                                      ;\
    push      -1                                            ;\
    mov       eax, offset handler                           ;\
    push      eax                                           ;\
    push      dword ptr fs:[0]                              ;\
    mov       dword ptr fs:[0], esp                         ;\
    push      ecx                                           ;\
    push      ebx                                           ;\
    push      esi                                           ;\
    push      edi                                           ;\
    mov       dword ptr [ebp - 0x10], esp                   ;\
    call      _ThrowWidget                                  ;\
    mov       ecx, dword ptr [ebp - 0x0C]                   ;\
    mov       dword ptr fs:[0], ecx                         ;\
    pop       edi                                           ;\
    pop       esi                                           ;\
    pop       ebx                                           ;\
    leave                                                   ;\
    ret

SPECIFIED_FUNCTION(_EsViolatorBadException, _EsBadExceptionFrameHandler)
SPECIFIED_FUNCTION(_EsViolatorAllowsInt, _EsAllowsIntFrameHandler)
