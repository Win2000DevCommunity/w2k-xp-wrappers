/*===========================================================================
  exmsvcrt_eh.h -- what ExMsvcrt's exception-handling sources share:
  the data Microsoft's x86 compilers emit for C++ exception handling and for
  structured exception handling (ehdata.h, the EH4 records of chandler4.c),
  the per-thread state the handlers keep, and the assembly primitives
  (exmsvcrt_cxxeh.S, exmsvcrt_eh4.S). Not a public header: ExMsvcrt's API is
  its export table.

  The C++ handler is Windows Vista SP2's (msvcrt.dll 7.0.6002, Visual C++
  2005's frame.cpp), the SEH handler Vista's _except_handler4_common
  (chandler4.c). Both run on the Windows 2000 C runtime's own per-thread
  data where the two runtimes share a field (the exception being handled and
  its context, the structured-exception translator), so a program's old
  frames (Windows 2000's __CxxFrameHandler) and new ones see one state.
===========================================================================*/
#ifndef EXMSVCRT_EH_H
#define EXMSVCRT_EH_H

/*---------------------------------------------------------------------------
  Exception codes and record flags (winnt.h, ehdata.h).
---------------------------------------------------------------------------*/
#define EX_EH_EXCEPTION_NUMBER          0xE06D7363UL  /* 'msc' | 0xE0000000: a C++ throw */
#define EX_MANAGED_EXCEPTION_CODE       0xE0434F4DUL  /* 'COM' | 0xE0000000: the CLR's   */
#define EX_STATUS_BREAKPOINT            0x80000003UL
#define EX_STATUS_UNWIND_CONSOLIDATE    0x80000026UL
#define EX_STATUS_STACK_BUFFER_OVERRUN  0xC0000409UL

#define EX_EXCEPTION_NONCONTINUABLE     0x01
#define EX_EXCEPTION_UNWINDING          0x02
#define EX_EXCEPTION_EXIT_UNWIND        0x04
#define EX_EXCEPTION_STACK_INVALID      0x08
#define EX_EXCEPTION_NESTED_CALL        0x10
#define EX_EXCEPTION_TARGET_UNWIND      0x20
#define EX_EXCEPTION_COLLIDED_UNWIND    0x40
/* Any of these: the handler is called to unwind, not to find a handler. */
#define EX_EXCEPTION_UNWIND             0x66

/* What a frame handler answers (EXCEPTION_DISPOSITION). */
#define EX_EXCEPTION_CONTINUE_EXECUTION 0
#define EX_EXCEPTION_CONTINUE_SEARCH    1
#define EX_EXCEPTION_COLLIDED_UNWIND_DISPOSITION 3

/* What an exception filter answers (excpt.h). */
#define EX_FILTER_EXECUTE_HANDLER       1
#define EX_FILTER_CONTINUE_SEARCH       0
#define EX_FILTER_CONTINUE_EXECUTION    (-1)

/* The magic numbers of a C++ throw's record and of a function's FuncInfo:
   Visual C++ 5/6 (and .NET), with exception specifications (2003), with
   the EHFlags field (2005). A thrown /clr:pure object carries the last. */
#define EX_EH_MAGIC_NUMBER1             0x19930520UL
#define EX_EH_MAGIC_NUMBER2             0x19930521UL
#define EX_EH_MAGIC_NUMBER3             0x19930522UL
#define EX_EH_PURE_MAGIC_NUMBER1        0x01994000UL
#define EX_EH_MAGIC_HAS_ES              EX_EH_MAGIC_NUMBER2
/* The top three bits of FuncInfo's magic number are BBT's flags. */
#define EX_FUNC_MAGIC_MASK              0x1FFFFFFFUL

/* FuncInfo.EHFlags: compiled with /EHs (synchronous: only C++ exceptions
   reach its catch blocks and destructors). */
#define EX_FI_EHS_FLAG                  0x00000001

/* The state of a function outside every try block and object lifetime. */
#define EX_EH_EMPTY_STATE               (-1)

/* A function whose FuncInfo has at most this many states keeps its current
   state in the low byte of its registration node (the compiler stores the
   state with a byte move); the upper bytes are then not part of it. */
#define EX_EH_BYTE_STATE_LIMIT          0x80

/*---------------------------------------------------------------------------
  The data of a thrown C++ object (ehdata.h).
---------------------------------------------------------------------------*/
/* PMD: where a base class lives inside the thrown object. */
typedef struct _EX_PMD {
    int memberDisplacement;          /* mdisp: offset of the base           */
    int vbtableDisplacement;         /* pdisp: offset of the vbtable, or -1 */
    int displacementWithinVbtable;   /* vdisp: entry inside the vbtable     */
} EX_PMD;

/* TypeDescriptor: a type_info object; its name is the decorated type name. */
typedef struct _EX_TYPE_DESCRIPTOR {
    const void *typeInfoVftable;     /* type_info's virtual function table  */
    void       *undecoratedName;     /* type_info::name()'s cached result   */
    char        decoratedName[1];    /* ".?AVclass@@", "H" for int, ...     */
} EX_TYPE_DESCRIPTOR;

/* CatchableType.properties */
#define EX_CT_IS_SIMPLE_TYPE            0x00000001   /* scalar or pointer: copy the bytes */
#define EX_CT_BY_REFERENCE_ONLY         0x00000002   /* catchable by reference only       */
#define EX_CT_HAS_VIRTUAL_BASE          0x00000004   /* copy constructor takes a flag     */

/* CatchableType: one type the thrown object can be caught as. */
typedef struct _EX_CATCHABLE_TYPE {
    unsigned int        properties;
    EX_TYPE_DESCRIPTOR *type;
    EX_PMD              thisDisplacement;  /* where that type is in the object */
    int                 size;              /* sizeof the type                  */
    void               *copyFunction;      /* its copy constructor, or NULL    */
} EX_CATCHABLE_TYPE;

typedef struct _EX_CATCHABLE_TYPE_ARRAY {
    int                count;
    EX_CATCHABLE_TYPE *types[1];
} EX_CATCHABLE_TYPE_ARRAY;

/* ThrowInfo.attributes */
#define EX_TI_IS_CONST                  0x00000001
#define EX_TI_IS_VOLATILE               0x00000002
#define EX_TI_IS_UNALIGNED              0x00000004
#define EX_TI_IS_PURE                   0x00000008   /* thrown by /clr:pure code */

/* ThrowInfo: what _CxxThrowException is given with the object. */
typedef struct _EX_THROW_INFO {
    unsigned int             attributes;
    void                    *destructor;          /* pmfnUnwind                     */
    void                    *forwardCompatibility;/* a newer runtime's handler      */
    EX_CATCHABLE_TYPE_ARRAY *catchableTypes;
} EX_THROW_INFO;

/* The exception record of a C++ throw. */
typedef struct _EX_EH_EXCEPTION_RECORD {
    DWORD          code;                 /* EX_EH_EXCEPTION_NUMBER            */
    DWORD          flags;
    struct _EX_EH_EXCEPTION_RECORD *nestedRecord;
    void          *address;
    DWORD          parameterCount;       /* 3                                 */
    DWORD          magicNumber;          /* EX_EH_MAGIC_NUMBER1 (or _PURE_)   */
    void          *exceptionObject;      /* NULL for a rethrow ("throw;")     */
    EX_THROW_INFO *throwInfo;            /* NULL for a rethrow                */
} EX_EH_EXCEPTION_RECORD;

/*---------------------------------------------------------------------------
  The data of a function with try blocks or objects to destroy (ehdata.h).
---------------------------------------------------------------------------*/
/* HandlerType.adjectives */
#define EX_HT_IS_CONST                  0x00000001
#define EX_HT_IS_VOLATILE               0x00000002
#define EX_HT_IS_UNALIGNED              0x00000004
#define EX_HT_IS_REFERENCE              0x00000008
#define EX_HT_IS_RESUMABLE              0x00000010
#define EX_HT_IS_STD_DOT_DOT            0x00000040   /* catch(...) of /EHs code: C++ only */
#define EX_HT_IS_COMPLUS_EH             0x80000000   /* the catch object is the frame     */

/* HandlerType: one catch clause. */
typedef struct _EX_HANDLER_TYPE {
    unsigned int        adjectives;
    EX_TYPE_DESCRIPTOR *type;            /* NULL for catch(...)                */
    int                 catchObjectDisplacement; /* from the frame pointer     */
    void               *handlerAddress;  /* the catch block (a funclet)        */
} EX_HANDLER_TYPE;

typedef struct _EX_TRY_BLOCK_MAP_ENTRY {
    int              tryLow;             /* first state of the try block       */
    int              tryHigh;            /* last state of the try block        */
    int              catchHigh;          /* last state of its catch blocks     */
    int              catchCount;
    EX_HANDLER_TYPE *handlers;
} EX_TRY_BLOCK_MAP_ENTRY;

typedef struct _EX_UNWIND_MAP_ENTRY {
    int   toState;                       /* the state after this action        */
    void *action;                        /* the destructor funclet, or NULL    */
} EX_UNWIND_MAP_ENTRY;

/* ESTypeList: a function's exception specification (Visual C++ 2003). */
typedef struct _EX_ES_TYPE_LIST {
    int              count;
    EX_HANDLER_TYPE *types;
} EX_ES_TYPE_LIST;

typedef struct _EX_FUNC_INFO {
    unsigned int            magicNumber;     /* EX_EH_MAGIC_NUMBER1/2/3, BBT flags */
    int                     maxState;
    EX_UNWIND_MAP_ENTRY    *unwindMap;
    unsigned int            tryBlockCount;
    EX_TRY_BLOCK_MAP_ENTRY *tryBlockMap;
    unsigned int            ipMapEntryCount; /* IA-64 only                        */
    void                   *ipToStateMap;
    EX_ES_TYPE_LIST        *exceptionSpecification; /* magic >= ..._NUMBER2     */
    int                     ehFlags;         /* magic >= ..._NUMBER3              */
} EX_FUNC_INFO;

/* The registration node a C++ function links at fs:[0]: its frame pointer
   (EBP) is the address just past the node, and the stack pointer to resume
   a catch continuation with is kept just before it. */
typedef struct _EX_EH_REGISTRATION_NODE {
    struct _EX_EH_REGISTRATION_NODE *next;
    void                            *frameHandler;
    int                              state;
} EX_EH_REGISTRATION_NODE;

#define EX_EH_FRAME_POINTER(node)   ((BYTE *)(node) + sizeof(EX_EH_REGISTRATION_NODE))
#define EX_EH_SAVED_STACK(node)     (((void **)(node))[-1])

/* FRAMEINFO: one catch block in progress, on the thread's chain. */
typedef struct _EX_FRAME_INFO {
    void                  *exceptionObject;
    struct _EX_FRAME_INFO *next;
} EX_FRAME_INFO;

/*---------------------------------------------------------------------------
  Structured exception handling, the Visual C++ 2005 frame (chandler4.c).
---------------------------------------------------------------------------*/
#define EX_EH4_TOPMOST_TRY_LEVEL        0xFFFFFFFEUL
#define EX_EH4_NO_GS_COOKIE             0xFFFFFFFEUL

typedef struct _EX_EH4_SCOPETABLE_RECORD {
    ULONG enclosingLevel;
    void *filterFunction;                /* NULL: a __finally block            */
    void *handlerAddress;
} EX_EH4_SCOPETABLE_RECORD;

typedef struct _EX_EH4_SCOPETABLE {
    ULONG gsCookieOffset;                /* EX_EH4_NO_GS_COOKIE: none          */
    ULONG gsCookieXorOffset;
    ULONG ehCookieOffset;
    ULONG ehCookieXorOffset;
    EX_EH4_SCOPETABLE_RECORD records[1];
} EX_EH4_SCOPETABLE;

typedef struct _EX_EXCEPTION_REGISTRATION_RECORD {
    struct _EX_EXCEPTION_REGISTRATION_RECORD *next;
    void                                     *handler;
} EX_EXCEPTION_REGISTRATION_RECORD;

typedef struct _EX_EXCEPTION_POINTERS {
    void *exceptionRecord;
    void *contextRecord;
} EX_EXCEPTION_POINTERS;

typedef struct _EX_EH4_EXCEPTION_REGISTRATION_RECORD {
    void                             *savedStack;
    EX_EXCEPTION_POINTERS            *exceptionPointers;
    EX_EXCEPTION_REGISTRATION_RECORD  subRecord;      /* what fs:[0] points at  */
    ULONG_PTR                         encodedScopeTable; /* ^ the image cookie */
    ULONG                             tryLevel;
} EX_EH4_EXCEPTION_REGISTRATION_RECORD;

/*---------------------------------------------------------------------------
  Per-thread state (exmsvcrt_ehstate.c).

  Windows 2000's msvcrt keeps the exception being handled and its context
  (for "throw;") in its own per-thread data, and those are used here too.
  The fields Vista's runtime added -- how many unwinds are in progress
  (uncaught_exception), the exception specification of an unexpected()
  call, the rethrow-in-progress flag and the chain of catch blocks -- are
  kept by ExMsvcrt per thread.
---------------------------------------------------------------------------*/
typedef struct _EX_EH_THREAD_STATE {
    LONG                   processingThrow;               /* _ProcessingThrow */
    const EX_ES_TYPE_LIST *currentExceptionSpecification; /* _curexcspec      */
    LONG                   rethrowInProgress;             /* _cxxReThrow      */
    EX_FRAME_INFO         *frameInfoChain;                /* _pFrameInfoChain */
    void                  *currentExceptionFallback;      /* see below        */
    void                  *currentContextFallback;
} EX_EH_THREAD_STATE;

/* The calling thread's state; never NULL (a thread whose state cannot be
   allocated ends the process with the C runtime's R6016, as Vista's
   __getptd does). */
EX_EH_THREAD_STATE *ExMsvcrtEhThreadState(void);

/* Where the thread's current exception and its context are kept: Windows
   2000's own per-thread fields, found once (exmsvcrt_ehstate.c) -- or, for
   an msvcrt whose layout is not the one recognized, ExMsvcrt's fallback
   fields, so the handlers still work (without sharing "throw;" with the
   runtime's own handler). */
void **ExMsvcrtCurrentExceptionSlot(void);
void **ExMsvcrtCurrentContextSlot(void);

/* The thread's structured-exception translator (_set_se_translator), or
   NULL. Read through the runtime's own _set_se_translator. */
typedef void (__cdecl *EX_SE_TRANSLATOR)(unsigned int code, EX_EXCEPTION_POINTERS *pointers);
EX_SE_TRANSLATOR ExMsvcrtCurrentTranslator(void);

/* Process attach / thread detach / process detach (DllEntry). */
void ExMsvcrtEhProcessAttach(void);
void ExMsvcrtEhThreadDetach(void);
void ExMsvcrtEhProcessDetach(void);

/* The random value ExMsvcrt's own guard registrations are XORed with
   (Vista's __security_cookie), and its check (exmsvcrt_cxxeh.S, Vista's
   __security_check_cookie: ECX compared, every register kept): a
   registration whose value does not match was overwritten, and the process
   is ended the way a /GS failure ends it (ExMsvcrtReportGuardFailure,
   Vista's __report_gsfailure). */
extern ULONG_PTR g_exMsvcrtGuardCookie;
void __fastcall ExMsvcrtCheckGuardCookie(ULONG_PTR value);
__declspec(noreturn) void __cdecl ExMsvcrtReportGuardFailure(void);

/* Vista's _inconsistency: the EH data contradicts itself; the inconsistency
   hook (none in Windows 2000) or terminate(). Does not return. */
__declspec(noreturn) void __cdecl ExMsvcrtInconsistency(void);

/* The C runtime's terminate(): the thread's terminate handler, then
   abort(). Does not return. */
__declspec(noreturn) void __cdecl ExMsvcrtTerminate(void);

/*---------------------------------------------------------------------------
  The C++ handler's pieces (exmsvcrt_cxxeh.c) that others call.
---------------------------------------------------------------------------*/
int __cdecl ExMsvcrtInternalCxxFrameHandler(EX_EH_EXCEPTION_RECORD *exceptionRecord,
                                            EX_EH_REGISTRATION_NODE *registration, void *context,
                                            void *dispatcherContext, const EX_FUNC_INFO *funcInfo,
                                            int catchDepth, EX_EH_REGISTRATION_NODE *markerRegistration,
                                            BOOL recursive);
void __cdecl ExMsvcrt__DestructExceptionObject(EX_EH_EXCEPTION_RECORD *exceptionRecord, BOOL throwFlag);

/*---------------------------------------------------------------------------
  Assembly primitives (exmsvcrt_cxxeh.S): code that changes EBP/ESP or the
  fs:[0] chain the way Vista's runtime does, which C cannot express.
---------------------------------------------------------------------------*/
/* Runs a funclet (catch block or destructor action) of the function whose
   registration node is given, with that function's frame pointer in EBP;
   returns what the funclet returns (a catch block: where to continue). */
void *__stdcall ExMsvcrtCallSettingFrame(void *funclet, EX_EH_REGISTRATION_NODE *registration,
                                         ULONG notificationCode);
/* Runs a catch block under the catch guard registration (Vista's
   _CallCatchBlock2), which hands exceptions raised inside it to the
   function's handler with the catch depth one deeper. */
void *__cdecl ExMsvcrtCallCatchBlock2(EX_EH_REGISTRATION_NODE *registration, const EX_FUNC_INFO *funcInfo,
                                      void *handlerAddress, int catchDepth, ULONG notificationCode);
/* RtlUnwind to the registration node, then the frames that were on top of
   it relinked (the dispatcher's own); the record's unwinding flag cleared. */
void __stdcall ExMsvcrtUnwindNestedFrames(EX_EH_REGISTRATION_NODE *registration,
                                          EX_EH_EXCEPTION_RECORD *exceptionRecord);
/* Continues at a catch block's continuation address in its function: the
   top registration removed, EBP and ESP of that function. Does not return. */
__declspec(noreturn) void __stdcall ExMsvcrtJumpToContinuation(void *address,
                                                              EX_EH_REGISTRATION_NODE *registration);
/* Calls a member function (thiscall: ECX = object) with 0, 1 or 2 more
   arguments. */
void __stdcall ExMsvcrtCallMemberFunction0(void *object, void *function);
void __stdcall ExMsvcrtCallMemberFunction1(void *object, void *function, void *argument);
void __stdcall ExMsvcrtCallMemberFunction2(void *object, void *function, void *argument, int flag);
/* Calls the thread's structured-exception translator under the translator
   guard registration; TRUE when the translator raised something this
   function handled or passed on (Vista's _CallSETranslator). */
BOOL __cdecl ExMsvcrtCallSETranslator(EX_EH_EXCEPTION_RECORD *exceptionRecord,
                                      EX_EH_REGISTRATION_NODE *registration, void *context,
                                      void *dispatcherContext, const EX_FUNC_INFO *funcInfo, int catchDepth,
                                      EX_EH_REGISTRATION_NODE *markerRegistration);
/* unexpected() for a violated exception specification (Vista's
   CallUnexpected): what unexpected() throws is rethrown with the
   specification recorded for the handler to check. Does not return. */
__declspec(noreturn) void __cdecl ExMsvcrtCallUnexpected(const EX_ES_TYPE_LIST *exceptionSpecification);

/* The non-local-goto notification codes a debugger sees (__NLG_Notify). */
#define EX_NLG_CATCH_ENTER              0x00000100  /* entering a catch block   */
#define EX_NLG_CATCH_LEAVE              0x00000002  /* back from a catch block  */
#define EX_NLG_DESTRUCTOR_ENTER         0x00000103  /* entering an unwind action */

#endif /* EXMSVCRT_EH_H */
