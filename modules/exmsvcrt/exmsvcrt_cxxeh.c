/*===========================================================================
  exmsvcrt_cxxeh.c -- the C++ exception handler of Windows Vista's C runtime
  (ExMsvcrt.dll): __CxxFrameHandler2 / __CxxFrameHandler3 and the functions
  around it that Windows XP's and Vista's msvcrt.dll export and Windows
  2000's lacks.

  WHY
  ---
  Every function a Microsoft compiler builds with C++ exception handling
  (try/catch, or objects with destructors under /EHs or /EHa) links a
  registration node at fs:[0] whose handler is a thunk: it loads the
  function's FuncInfo into EAX and jumps to the C runtime's frame handler.
  Visual C++ 6 jumps to __CxxFrameHandler, which Windows 2000's msvcrt.dll
  has (magic number 0x19930520 only). Visual C++ 2005 and later jump to
  __CxxFrameHandler3 (FuncInfo magic 0x19930522, with the /EHs flag),
  Visual C++ 2003's /d1ESrt code to __CxxFrameHandler2 -- names only
  Vista's msvcrt.dll has among the system runtimes. A program built for
  Vista with the system C runtime (InkBall, the Direct3D shader compiler
  d3dcompiler_47.dll) imports them, and without them it does not load.

  WHAT
  ----
  This is Vista SP2's handler (msvcrt.dll 7.0.6002.18005, Visual C++ 2005's
  frame.cpp), function for function; the addresses in the comments are
  Vista's. It handles every FuncInfo generation (0x19930520 to 0x19930522)
  and every throw (Windows 2000's own _CxxThrowException makes the same
  record as Vista's), so old and new frames of one program interleave:

    __CxxFrameHandler2/3 (0x70883859) -> InternalCxxFrameHandler (0x70883896)
        skips /EHs frames for anything but C++ exceptions, destroys the
        frame's objects when unwinding, otherwise FindHandler.
    FindHandler (0x7088391B)
        "throw;" takes the thread's current exception; the try blocks at the
        catch depth that cover the current state are matched against every
        type the thrown object can be caught as (TypeMatch); a match runs
        the catch block (CatchIt). Foreign (SEH) exceptions go through the
        structured-exception translator or to catch(...)
        (FindHandlerForForeignException). Exception specifications (/d1ESrt)
        call unexpected() and turn what it throws into std::bad_exception.
    CatchIt / CallCatchBlock (0x70883A6C / 0x7088361C)
        builds the catch object (copy constructor, by reference, by value),
        unwinds the frames above (RtlUnwind) and the function's own objects
        up to the try block, then runs the catch block as a funclet under a
        guard registration. A rethrow inside it is caught by
        ExFilterRethrow; otherwise execution continues at the address the
        catch block returns, in its function (JumpToContinuation).

  The per-thread state is described in exmsvcrt_ehstate.c, the assembly
  primitives (funclet calls, the guard registrations, unexpected()) in
  exmsvcrt_cxxeh.S.

  Exported here as well: __DestructExceptionObject and __uncaught_exception
  (both Windows XP's too), the helpers of managed (C++/CLI) catch blocks
  that XP's and Vista's msvcrt export (__CxxExceptionFilter,
  __CxxRegisterExceptionObject, __CxxUnregisterExceptionObject,
  __CxxDetectRethrow, __CxxQueryExceptionSize, __CxxCallUnwindDtor and
  Vista's __CxxCallUnwindDelDtor / __CxxCallUnwindVecDtor), and the
  bad_cast / bad_typeid / exception constructors Windows 2000 lacks.

  The handler's own guarded blocks (__try / __except / __finally, as in
  Vista's frame.cpp) are compiled with Windows 2000's msvcrt
  _except_handler3, the structured exception handler of the runtime this
  module extends.
===========================================================================*/
#include "excore.h"
#include "exmsvcrt_eh.h"

/*---------------------------------------------------------------------------
  The Windows 2000 C runtime.
---------------------------------------------------------------------------*/
__declspec(dllimport) void * __cdecl memmove(void *destination, const void *source, SIZE_T size);

/* _CxxThrowException (stdcall) and the C++ classes of the runtime. */
__declspec(dllimport) __declspec(noreturn) void __stdcall RuntimeCxxThrowException(void *object,
                                                                                const EX_THROW_INFO *throwInfo)
    __asm__("__CxxThrowException@8");
__declspec(dllimport) void *__thiscall RuntimeExceptionConstruct(void *self, const char *const *message)
    __asm__("??0exception@@QAE@ABQBD@Z");
__declspec(dllimport) void *__thiscall RuntimeExceptionCopyConstruct(void *self, const void *other)
    __asm__("??0exception@@QAE@ABV0@@Z");
__declspec(dllimport) void __thiscall RuntimeExceptionDestruct(void *self)
    __asm__("??1exception@@UAE@XZ");
__declspec(dllimport) const char *__thiscall RuntimeExceptionWhat(const void *self)
    __asm__("?what@exception@@UBEPBDXZ");
__declspec(dllimport) void *__thiscall RuntimeBadTypeidConstruct(void *self, const char *message)
    __asm__("??0bad_typeid@@QAE@PBD@Z");
__declspec(dllimport) void __thiscall RuntimeTypeInfoDestruct(void *self)
    __asm__("??1type_info@@UAE@XZ");
__declspec(dllimport) int __thiscall RuntimeTypeInfoEquals(const void *self, const void *other)
    __asm__("??8type_info@@QBEHABV0@@Z");
__declspec(dllimport) void __cdecl RuntimeOperatorDelete(void *memory)
    __asm__("??3@YAXPAX@Z");
/* The runtime's virtual function tables of exception and bad_cast. */
__declspec(dllimport) extern const void *const RuntimeExceptionVftable[]
    __asm__("??_7exception@@6B@");
__declspec(dllimport) extern const void *const RuntimeBadCastVftable[]
    __asm__("??_7bad_cast@@6B@");

/* A member function's "scalar deleting destructor" flag: free the object. */
#define DELETE_OBJECT_FLAG      0x00000001

/*---------------------------------------------------------------------------
  Small predicates and accessors.
---------------------------------------------------------------------------*/
/* PER_IS_MSVC_EH: the record of a C++ throw by a runtime of any version. */
static BOOL IsCxxThrow(const EX_EH_EXCEPTION_RECORD *record)
{
    return record->code == EX_EH_EXCEPTION_NUMBER && record->parameterCount == 3 &&
           (record->magicNumber == EX_EH_MAGIC_NUMBER1 || record->magicNumber == EX_EH_MAGIC_NUMBER2 ||
            record->magicNumber == EX_EH_MAGIC_NUMBER3);
}

/* "throw;": a C++ throw without a ThrowInfo. */
static BOOL IsCxxRethrow(const EX_EH_EXCEPTION_RECORD *record)
{
    return IsCxxThrow(record) && record->throwInfo == NULL;
}

static unsigned int FuncInfoMagic(const EX_FUNC_INFO *funcInfo)
{
    return funcInfo->magicNumber & EX_FUNC_MAGIC_MASK;
}

/* GetCurrentState: a function with few states keeps its state in the low
   byte of the node (see EX_EH_BYTE_STATE_LIMIT). */
static int CurrentState(const EX_EH_REGISTRATION_NODE *registration, const EX_FUNC_INFO *funcInfo)
{
    if (funcInfo->maxState > EX_EH_BYTE_STATE_LIMIT)
        return registration->state;
    return (int)(signed char)(registration->state & 0xFF);
}

/* catch(...) -- no type, or a type with an empty name. */
static BOOL IsEllipsisType(const EX_TYPE_DESCRIPTOR *type)
{
    return type == NULL || type->decoratedName[0] == 0;
}

/* The decorated names of two type descriptors are the same string. */
static BOOL TypeNamesEqual(const char *first, const char *second)
{
    while (*first == *second) {
        if (*first == 0)
            return TRUE;
        first++;
        second++;
    }
    return FALSE;
}

/*---------------------------------------------------------------------------
  __TypeMatch (0x70883329): can the catch clause take the thrown object as
  this catchable type? The same descriptor or the same decorated name, a
  reference catch for a by-reference-only type, and const / volatile
  catches for const / volatile throws. catch(...) takes everything.
---------------------------------------------------------------------------*/
static BOOL TypeMatch(const EX_HANDLER_TYPE *handler, const EX_CATCHABLE_TYPE *catchable,
                      const EX_THROW_INFO *throwInfo)
{
    if (IsEllipsisType(handler->type))
        return TRUE;
    if (handler->type != catchable->type &&
        !TypeNamesEqual(handler->type->decoratedName, catchable->type->decoratedName))
        return FALSE;
    if ((catchable->properties & EX_CT_BY_REFERENCE_ONLY) && !(handler->adjectives & EX_HT_IS_REFERENCE))
        return FALSE;
    if ((throwInfo->attributes & EX_TI_IS_CONST) && !(handler->adjectives & EX_HT_IS_CONST))
        return FALSE;
    if ((throwInfo->attributes & EX_TI_IS_VOLATILE) && !(handler->adjectives & EX_HT_IS_VOLATILE))
        return FALSE;
    return TRUE;
}

/*---------------------------------------------------------------------------
  __AdjustPointer (0x70883B25): the address of the base class the PMD
  describes inside the object, through the virtual base table when the base
  is virtual. Not inlined, so a fault reading a damaged object happens in a
  call -- inside the guarded block of the caller.
---------------------------------------------------------------------------*/
static __attribute__((noinline)) void *AdjustPointer(void *object, const EX_PMD *pmd)
{
    BYTE *adjusted = (BYTE *)object + pmd->memberDisplacement;
    if (pmd->vbtableDisplacement >= 0) {
        const BYTE *vbtable = *(const BYTE **)((BYTE *)object + pmd->vbtableDisplacement);
        adjusted += *(const int *)(vbtable + pmd->displacementWithinVbtable) + pmd->vbtableDisplacement;
    }
    return adjusted;
}

/*---------------------------------------------------------------------------
  The chain of catch blocks in progress (__CreateFrameInfo 0x708833D4,
  __FindAndUnlinkFrame 0x708833FD, __IsExceptionObjectToBeDestroyed
  0x7088375C): an exception object still referenced by an outer catch block
  of the thread (caught again after "throw;") is not destroyed by the inner.
---------------------------------------------------------------------------*/
static EX_FRAME_INFO *CreateFrameInfo(EX_FRAME_INFO *frameInfo, void *exceptionObject)
{
    EX_EH_THREAD_STATE *state = ExMsvcrtEhThreadState();
    frameInfo->exceptionObject = exceptionObject;
    frameInfo->next = state->frameInfoChain;
    state->frameInfoChain = frameInfo;
    return frameInfo;
}

static void FindAndUnlinkFrame(EX_FRAME_INFO *frameInfo)
{
    EX_EH_THREAD_STATE *state = ExMsvcrtEhThreadState();
    EX_FRAME_INFO *previous;

    if (frameInfo == state->frameInfoChain) {
        state->frameInfoChain = frameInfo->next;
        return;
    }
    for (previous = state->frameInfoChain; previous != NULL; previous = previous->next) {
        if (previous->next == NULL)
            break;
        if (previous->next == frameInfo) {
            previous->next = frameInfo->next;
            return;
        }
    }
    ExMsvcrtInconsistency();                      /* not on the chain */
}

static BOOL IsExceptionObjectToBeDestroyed(void *exceptionObject)
{
    const EX_FRAME_INFO *frameInfo;
    for (frameInfo = ExMsvcrtEhThreadState()->frameInfoChain; frameInfo != NULL; frameInfo = frameInfo->next)
        if (frameInfo->exceptionObject == exceptionObject)
            return FALSE;
    return TRUE;
}

/*---------------------------------------------------------------------------
  __DestructExceptionObject (0x70883561, exported): the thrown object's
  destructor (ThrowInfo.pmfnUnwind). An exception it raises ends the
  process through terminate() when throwFlag is set -- the object is being
  destroyed while another exception is in flight -- and propagates
  otherwise. Only the low byte of throwFlag counts (a BOOLEAN).
---------------------------------------------------------------------------*/
void __cdecl ExMsvcrt__DestructExceptionObject(EX_EH_EXCEPTION_RECORD *exceptionRecord, BOOL throwFlag)
{
    __try {
        if (exceptionRecord != NULL && exceptionRecord->code == EX_EH_EXCEPTION_NUMBER &&
            exceptionRecord->throwInfo != NULL && exceptionRecord->throwInfo->destructor != NULL)
            ExMsvcrtCallMemberFunction0(exceptionRecord->exceptionObject, exceptionRecord->throwInfo->destructor);
    } __except ((throwFlag & 0xFF) != 0 ? EX_FILTER_EXECUTE_HANDLER : EX_FILTER_CONTINUE_SEARCH) {
        ExMsvcrtTerminate();
    }
}

/*---------------------------------------------------------------------------
  __FrameUnwindFilter (0x708B2921): an exception raised by a destructor while
  objects are being destroyed. A C++ exception escaping a destructor during
  unwinding ends the process (terminate); a managed exception leaves the
  unwind count one less; everything goes on searching.
---------------------------------------------------------------------------*/
static int FrameUnwindFilter(EX_EXCEPTION_POINTERS *pointers)
{
    DWORD code = ((const EX_EH_EXCEPTION_RECORD *)pointers->exceptionRecord)->code;
    EX_EH_THREAD_STATE *state;

    if (code == EX_MANAGED_EXCEPTION_CODE) {
        state = ExMsvcrtEhThreadState();
        if (state->processingThrow > 0)
            state->processingThrow--;
    } else if (code == EX_EH_EXCEPTION_NUMBER) {
        ExMsvcrtEhThreadState()->processingThrow = 0;
        ExMsvcrtTerminate();
    }
    return EX_FILTER_CONTINUE_SEARCH;
}

/*---------------------------------------------------------------------------
  __FrameUnwindToState (0x70883599): runs the function's unwind actions
  (destructors of its objects) from its current state down to targetState,
  each action entered with the state already set to where it leads. While
  it runs, uncaught_exception() is true.
---------------------------------------------------------------------------*/
static void FrameUnwindToState(EX_EH_REGISTRATION_NODE *registration, void *dispatcherContext,
                               const EX_FUNC_INFO *funcInfo, int targetState)
{
    EX_EH_THREAD_STATE *volatile threadState;
    volatile int currentState = CurrentState(registration, funcInfo);

    (void)dispatcherContext;                     /* x86 keeps the state in the node */
    threadState = ExMsvcrtEhThreadState();
    threadState->processingThrow++;
    __try {
        while (currentState != targetState) {
            const EX_UNWIND_MAP_ENTRY *entry;
            int nextState;

            if (currentState <= EX_EH_EMPTY_STATE || currentState >= funcInfo->maxState)
                ExMsvcrtInconsistency();
            entry = &funcInfo->unwindMap[currentState];
            nextState = entry->toState;
            __try {
                if (entry->action != NULL) {
                    registration->state = nextState;
                    ExMsvcrtCallSettingFrame(entry->action, registration, EX_NLG_DESTRUCTOR_ENTER);
                }
            } __except (FrameUnwindFilter(_exception_info())) {
                /* not reached: the filter never takes the exception */
            }
            currentState = nextState;
        }
    } __finally {
        if (threadState->processingThrow > 0)
            threadState->processingThrow--;
    }
    if (currentState != targetState)
        ExMsvcrtInconsistency();
    registration->state = currentState;
}

/*---------------------------------------------------------------------------
  __BuildCatchObjectHelper (0x708377F9): copies the thrown object into the
  catch clause's object where the copy needs no constructor, and says which
  constructor call the copy needs otherwise:
      0  nothing (catch(...), no catch object, a reference, plain bytes)
      1  the copy constructor
      2  the copy constructor of a class with virtual bases (a flag more).
  A fault while copying ends the process (terminate).
---------------------------------------------------------------------------*/
static void **CatchObjectAddress(const EX_HANDLER_TYPE *handler, EX_EH_REGISTRATION_NODE *registration)
{
    /* A managed catch passes the object's storage itself. */
    if (handler->adjectives & EX_HT_IS_COMPLUS_EH)
        return (void **)registration;
    return (void **)(EX_EH_FRAME_POINTER(registration) + handler->catchObjectDisplacement);
}

static int BuildCatchObjectHelper(EX_EH_EXCEPTION_RECORD *exceptionRecord, EX_EH_REGISTRATION_NODE *registration,
                                  const EX_HANDLER_TYPE *handler, const EX_CATCHABLE_TYPE *catchable)
{
    volatile int copyKind = 0;
    void **catchObject;
    void *thrownObject;

    if (IsEllipsisType(handler->type) ||
        (handler->catchObjectDisplacement == 0 && !(handler->adjectives & EX_HT_IS_COMPLUS_EH)))
        return 0;                                 /* no object to build */
    catchObject = CatchObjectAddress(handler, registration);
    thrownObject = exceptionRecord->exceptionObject;

    __try {
        if (handler->adjectives & EX_HT_IS_REFERENCE) {
            /* catch (T &): a pointer to the object (adjusted to the base) */
            if (thrownObject == NULL || catchObject == NULL)
                ExMsvcrtInconsistency();
            *catchObject = thrownObject;
            *catchObject = AdjustPointer(*catchObject, &catchable->thisDisplacement);
        } else if (catchable->properties & EX_CT_IS_SIMPLE_TYPE) {
            /* a scalar or a pointer: its bytes; a pointer adjusted */
            if (thrownObject == NULL || catchObject == NULL)
                ExMsvcrtInconsistency();
            memmove(catchObject, thrownObject, (SIZE_T)catchable->size);
            if (catchable->size == (int)sizeof(void *) && *catchObject != NULL)
                *catchObject = AdjustPointer(*catchObject, &catchable->thisDisplacement);
        } else if (catchable->copyFunction == NULL) {
            /* a class with a trivial copy: the bytes of the base */
            if (thrownObject == NULL || catchObject == NULL)
                ExMsvcrtInconsistency();
            memmove(catchObject, AdjustPointer(thrownObject, &catchable->thisDisplacement),
                    (SIZE_T)catchable->size);
        } else {
            /* a class with a copy constructor: the caller calls it */
            if (thrownObject == NULL || catchObject == NULL || catchable->copyFunction == NULL)
                ExMsvcrtInconsistency();
            copyKind = (catchable->properties & EX_CT_HAS_VIRTUAL_BASE) ? 2 : 1;
        }
    } __except (EX_FILTER_EXECUTE_HANDLER) {
        ExMsvcrtTerminate();
    }
    return copyKind;
}

/*---------------------------------------------------------------------------
  __BuildCatchObject (0x7088377C): the catch clause's object, copy
  constructed when it needs a constructor. A copy constructor that raises an
  exception ends the process (terminate).
---------------------------------------------------------------------------*/
static void BuildCatchObject(EX_EH_EXCEPTION_RECORD *exceptionRecord, EX_EH_REGISTRATION_NODE *registration,
                             const EX_HANDLER_TYPE *handler, const EX_CATCHABLE_TYPE *catchable)
{
    void **catchObject = CatchObjectAddress(handler, registration);

    __try {
        switch (BuildCatchObjectHelper(exceptionRecord, registration, handler, catchable)) {
            case 1:
                ExMsvcrtCallMemberFunction1(catchObject, catchable->copyFunction,
                                            AdjustPointer(exceptionRecord->exceptionObject,
                                                          &catchable->thisDisplacement));
                break;
            case 2:
                ExMsvcrtCallMemberFunction2(catchObject, catchable->copyFunction,
                                            AdjustPointer(exceptionRecord->exceptionObject,
                                                          &catchable->thisDisplacement),
                                            1);
                break;
            default:
                break;
        }
    } __except (EX_FILTER_EXECUTE_HANDLER) {
        ExMsvcrtTerminate();
    }
}

/*---------------------------------------------------------------------------
  ExFilterRethrow (0x7087E4B5): the filter around a running catch block --
  takes a "throw;" of the catch block (recording that a rethrow is in
  progress), lets everything else pass.
---------------------------------------------------------------------------*/
static int ExFilterRethrow(EX_EXCEPTION_POINTERS *pointers)
{
    const EX_EH_EXCEPTION_RECORD *record = (const EX_EH_EXCEPTION_RECORD *)pointers->exceptionRecord;
    if (IsCxxRethrow(record)) {
        ExMsvcrtEhThreadState()->rethrowInProgress = 1;
        return EX_FILTER_EXECUTE_HANDLER;
    }
    return EX_FILTER_CONTINUE_SEARCH;
}

/*---------------------------------------------------------------------------
  CallCatchBlock (0x7088361C): runs the catch block, with the exception as
  the thread's current exception (for "throw;") and on the chain of catch
  blocks. Returns where to continue, or NULL when the catch block rethrew:
  its objects are then destroyed down to the state outside the catch block
  and the search goes on. The exception object is destroyed when the catch
  block ends, unless an outer catch block of the thread still uses it.
---------------------------------------------------------------------------*/
static void *CallCatchBlock(EX_EH_EXCEPTION_RECORD *exceptionRecord, EX_EH_REGISTRATION_NODE *registration,
                            void *context, const EX_FUNC_INFO *funcInfo, void *handlerAddress, int catchDepth,
                            ULONG notificationCode)
{
    /* Starts non-NULL: NULL only after a rethrow. */
    void *volatile continuation = handlerAddress;
    void *savedStack = EX_EH_SAVED_STACK(registration);
    void **currentExceptionSlot = ExMsvcrtCurrentExceptionSlot();
    void **currentContextSlot = ExMsvcrtCurrentContextSlot();
    void *savedException = *currentExceptionSlot;
    void *savedContext = *currentContextSlot;
    EX_FRAME_INFO frameInfo;
    EX_FRAME_INFO *frameInfoLink = CreateFrameInfo(&frameInfo, exceptionRecord->exceptionObject);

    *currentExceptionSlot = exceptionRecord;
    *currentContextSlot = context;
    __try {
        __try {
            continuation = ExMsvcrtCallCatchBlock2(registration, funcInfo, handlerAddress, catchDepth,
                                                   notificationCode);
        } __except (ExFilterRethrow(_exception_info())) {
            /* The catch block rethrew: unwind its objects to the state the
               function is in after the whole try/catch. */
            int state = CurrentState(registration, funcInfo);
            unsigned int tryIndex;

            ExMsvcrtEhThreadState()->rethrowInProgress = 0;
            for (tryIndex = 0; tryIndex < funcInfo->tryBlockCount; tryIndex++) {
                const EX_TRY_BLOCK_MAP_ENTRY *tryBlock = &funcInfo->tryBlockMap[tryIndex];
                if (state > tryBlock->tryHigh && state <= tryBlock->catchHigh) {
                    state = funcInfo->unwindMap[tryBlock->tryHigh + 1].toState;
                    break;
                }
            }
            FrameUnwindToState(registration, NULL, funcInfo, state);
            continuation = NULL;
        }
    } __finally {
        EX_EH_SAVED_STACK(registration) = savedStack;
        FindAndUnlinkFrame(frameInfoLink);
        *currentExceptionSlot = savedException;
        *currentContextSlot = savedContext;
        if (IsCxxThrow(exceptionRecord) && continuation != NULL &&
            IsExceptionObjectToBeDestroyed(exceptionRecord->exceptionObject))
            ExMsvcrt__DestructExceptionObject(exceptionRecord, _abnormal_termination());
    }
    return continuation;
}

/*---------------------------------------------------------------------------
  CatchIt (0x70883A6C): the catch clause takes the exception -- its object
  built, the frames above this function unwound (from the marker node when
  the handler runs inside a catch block or a translator call), the
  function's objects destroyed down to the try block's state -- and runs.
  Does not return when the catch block ends normally.
---------------------------------------------------------------------------*/
static void CatchIt(EX_EH_EXCEPTION_RECORD *exceptionRecord, EX_EH_REGISTRATION_NODE *registration, void *context,
                    void *dispatcherContext, const EX_FUNC_INFO *funcInfo, const EX_HANDLER_TYPE *handler,
                    const EX_CATCHABLE_TYPE *catchable, const EX_TRY_BLOCK_MAP_ENTRY *tryBlock, int catchDepth,
                    EX_EH_REGISTRATION_NODE *markerRegistration)
{
    void *continuation;

    if (catchable != NULL)
        BuildCatchObject(exceptionRecord, registration, handler, catchable);
    ExMsvcrtUnwindNestedFrames(markerRegistration != NULL ? markerRegistration : registration, exceptionRecord);
    FrameUnwindToState(registration, dispatcherContext, funcInfo, tryBlock->tryLow);
    registration->state = tryBlock->tryHigh + 1;
    continuation = CallCatchBlock(exceptionRecord, registration, context, funcInfo, handler->handlerAddress,
                                  catchDepth, EX_NLG_CATCH_ENTER);
    if (continuation != NULL)
        ExMsvcrtJumpToContinuation(continuation, registration);
}

/*---------------------------------------------------------------------------
  _GetRangeOfTrysToCheck (0x70883423): the try blocks a search at this catch
  depth considers -- those inside the innermost catch block the state is
  in, one level of catch blocks per catch depth. (Vista reads the entry
  before the map when the scan passes its start, and then ignores what it
  read; here the end is tested first, with the same outcome.)
---------------------------------------------------------------------------*/
static const EX_TRY_BLOCK_MAP_ENTRY *GetRangeOfTrysToCheck(const EX_FUNC_INFO *funcInfo, int catchDepth,
                                                           int currentState, unsigned int *firstIndex,
                                                           unsigned int *endIndex)
{
    const EX_TRY_BLOCK_MAP_ENTRY *tryBlocks = funcInfo->tryBlockMap;
    unsigned int start = funcInfo->tryBlockCount;
    unsigned int end = start;
    unsigned int endCandidate = end;

    while (catchDepth >= 0) {
        if (start == (unsigned int)-1)
            ExMsvcrtInconsistency();
        start--;
        if (start == (unsigned int)-1 ||
            (tryBlocks[start].tryHigh < currentState && currentState <= tryBlocks[start].catchHigh)) {
            catchDepth--;
            end = endCandidate;
            endCandidate = start;
        }
    }
    start++;
    *firstIndex = start;
    *endIndex = end;
    if (end > funcInfo->tryBlockCount || start > end)
        ExMsvcrtInconsistency();
    return &tryBlocks[start];
}

/*---------------------------------------------------------------------------
  IsInExceptionSpec (0x708B2C08): may the thrown object leave a function
  with this exception specification?
---------------------------------------------------------------------------*/
static BOOL IsInExceptionSpec(const EX_EH_EXCEPTION_RECORD *exceptionRecord,
                              const EX_ES_TYPE_LIST *exceptionSpecification)
{
    const EX_CATCHABLE_TYPE_ARRAY *catchableTypes;
    BOOL found = FALSE;
    int specIndex, typeIndex;

    if (exceptionSpecification == NULL) {
        ExMsvcrtInconsistency();
    }
    catchableTypes = exceptionRecord->throwInfo->catchableTypes;
    for (specIndex = 0; specIndex < exceptionSpecification->count; specIndex++) {
        for (typeIndex = 0; typeIndex < catchableTypes->count; typeIndex++) {
            if (TypeMatch(&exceptionSpecification->types[specIndex], catchableTypes->types[typeIndex],
                          exceptionRecord->throwInfo)) {
                found = TRUE;
                break;
            }
        }
    }
    return found;
}

/*===========================================================================
  std::bad_exception -- what a violated exception specification that lists
  it turns the exception into. Vista's msvcrt defines the class; Windows
  2000's has its base, exception (vftable, what text, whether to free it),
  whose constructors, destructor and what() the class uses here. The type
  data -- descriptors, RTTI hierarchy, ThrowInfo -- are Vista's.
===========================================================================*/
typedef struct _EX_BAD_EXCEPTION {
    const void *const *vftable;
    const char        *whatText;
    int                freeWhatText;
} EX_BAD_EXCEPTION;

typedef struct _EX_BASE_CLASS_DESCRIPTOR {
    EX_TYPE_DESCRIPTOR *type;
    unsigned int        containedBaseCount;
    EX_PMD              where;
    unsigned int        attributes;          /* 0x40: has the hierarchy pointer */
    const void         *classHierarchy;
} EX_BASE_CLASS_DESCRIPTOR;

typedef struct _EX_CLASS_HIERARCHY_DESCRIPTOR {
    unsigned int signature;
    unsigned int attributes;
    unsigned int baseClassCount;
    const EX_BASE_CLASS_DESCRIPTOR *const *baseClasses;
} EX_CLASS_HIERARCHY_DESCRIPTOR;

typedef struct _EX_COMPLETE_OBJECT_LOCATOR {
    unsigned int                         signature;
    unsigned int                         offset;
    unsigned int                         constructorDisplacementOffset;
    EX_TYPE_DESCRIPTOR                  *type;
    const EX_CLASS_HIERARCHY_DESCRIPTOR *classHierarchy;
} EX_COMPLETE_OBJECT_LOCATOR;

#define BASE_CLASS_HAS_HIERARCHY    0x40

/* type_info's virtual function table for the descriptors below (its one
   virtual function: the scalar deleting destructor). */
static void *__thiscall TypeInfoScalarDeletingDestructor(void *self, unsigned int flags)
{
    RuntimeTypeInfoDestruct(self);
    if (flags & DELETE_OBJECT_FLAG)
        RuntimeOperatorDelete(self);
    return self;
}
static const void *const g_typeInfoVftable[] = { (const void *)TypeInfoScalarDeletingDestructor };

/* The descriptors are written by type_info::name() (its cached name), so
   they are not const. */
static struct {
    const void *typeInfoVftable;
    void       *undecoratedName;
    char        decoratedName[sizeof(".?AVbad_exception@std@@")];
} g_badExceptionType = { g_typeInfoVftable, NULL, ".?AVbad_exception@std@@" };

static struct {
    const void *typeInfoVftable;
    void       *undecoratedName;
    char        decoratedName[sizeof(".?AVexception@@")];
} g_exceptionType = { g_typeInfoVftable, NULL, ".?AVexception@@" };

#define BAD_EXCEPTION_TYPE  ((EX_TYPE_DESCRIPTOR *)&g_badExceptionType)
#define EXCEPTION_TYPE      ((EX_TYPE_DESCRIPTOR *)&g_exceptionType)

static const EX_CLASS_HIERARCHY_DESCRIPTOR g_exceptionHierarchy;
static const EX_CLASS_HIERARCHY_DESCRIPTOR g_badExceptionHierarchy;
static const EX_BASE_CLASS_DESCRIPTOR g_exceptionBase = {
    EXCEPTION_TYPE, 0, { 0, -1, 0 }, BASE_CLASS_HAS_HIERARCHY, &g_exceptionHierarchy
};
static const EX_BASE_CLASS_DESCRIPTOR g_badExceptionBase = {
    BAD_EXCEPTION_TYPE, 1, { 0, -1, 0 }, BASE_CLASS_HAS_HIERARCHY, &g_badExceptionHierarchy
};
static const EX_BASE_CLASS_DESCRIPTOR *const g_exceptionBases[] = { &g_exceptionBase };
static const EX_BASE_CLASS_DESCRIPTOR *const g_badExceptionBases[] = { &g_badExceptionBase, &g_exceptionBase };
static const EX_CLASS_HIERARCHY_DESCRIPTOR g_exceptionHierarchy = { 0, 0, 1, g_exceptionBases };
static const EX_CLASS_HIERARCHY_DESCRIPTOR g_badExceptionHierarchy = { 0, 0, 2, g_badExceptionBases };
static const EX_COMPLETE_OBJECT_LOCATOR g_badExceptionLocator = {
    0, 0, 0, BAD_EXCEPTION_TYPE, &g_badExceptionHierarchy
};

static void __thiscall BadExceptionDestruct(EX_BAD_EXCEPTION *self);
static void *__thiscall BadExceptionScalarDeletingDestructor(EX_BAD_EXCEPTION *self, unsigned int flags);
static const char *__thiscall BadExceptionWhat(const EX_BAD_EXCEPTION *self);

/* The virtual function table, preceded by the object locator (RTTI). */
static const void *const g_badExceptionVftableWithLocator[] = {
    &g_badExceptionLocator,
    (const void *)BadExceptionScalarDeletingDestructor,
    (const void *)BadExceptionWhat,
};
#define BAD_EXCEPTION_VFTABLE   (&g_badExceptionVftableWithLocator[1])

/* bad_exception(const char *message) */
static EX_BAD_EXCEPTION *BadExceptionConstruct(EX_BAD_EXCEPTION *self, const char *message)
{
    RuntimeExceptionConstruct(self, &message);
    self->vftable = BAD_EXCEPTION_VFTABLE;
    return self;
}

/* bad_exception(const bad_exception &) -- the copy into a catch object. */
static EX_BAD_EXCEPTION *__thiscall BadExceptionCopyConstruct(EX_BAD_EXCEPTION *self,
                                                             const EX_BAD_EXCEPTION *other)
{
    RuntimeExceptionCopyConstruct(self, other);
    self->vftable = BAD_EXCEPTION_VFTABLE;
    return self;
}

/* exception(const exception &) -- the copy of a catch (exception) clause. */
static void *__thiscall ExceptionCopyConstruct(void *self, const void *other)
{
    return RuntimeExceptionCopyConstruct(self, other);
}

static void __thiscall BadExceptionDestruct(EX_BAD_EXCEPTION *self)
{
    self->vftable = BAD_EXCEPTION_VFTABLE;
    RuntimeExceptionDestruct(self);
}

static void *__thiscall BadExceptionScalarDeletingDestructor(EX_BAD_EXCEPTION *self, unsigned int flags)
{
    BadExceptionDestruct(self);
    if (flags & DELETE_OBJECT_FLAG)
        RuntimeOperatorDelete(self);
    return self;
}

static const char *__thiscall BadExceptionWhat(const EX_BAD_EXCEPTION *self)
{
    return RuntimeExceptionWhat(self);
}

static const EX_CATCHABLE_TYPE g_badExceptionCatchable = {
    0, BAD_EXCEPTION_TYPE, { 0, -1, 0 }, sizeof(EX_BAD_EXCEPTION), (void *)BadExceptionCopyConstruct
};
static const EX_CATCHABLE_TYPE g_exceptionCatchable = {
    0, EXCEPTION_TYPE, { 0, -1, 0 }, sizeof(EX_BAD_EXCEPTION), (void *)ExceptionCopyConstruct
};
static const struct {
    int                      count;
    const EX_CATCHABLE_TYPE *types[2];
} g_badExceptionCatchableTypes = { 2, { &g_badExceptionCatchable, &g_exceptionCatchable } };

static const EX_THROW_INFO g_badExceptionThrowInfo = {
    0, (void *)BadExceptionDestruct, NULL, (EX_CATCHABLE_TYPE_ARRAY *)&g_badExceptionCatchableTypes
};

/* throw std::bad_exception("bad exception"); */
static __declspec(noreturn) void ThrowBadException(void)
{
    EX_BAD_EXCEPTION object;
    BadExceptionConstruct(&object, "bad exception");
    RuntimeCxxThrowException(&object, &g_badExceptionThrowInfo);
}

/*---------------------------------------------------------------------------
  FindHandlerForForeignException (0x708B2E72): an exception that is not a
  C++ throw (an access violation, ...). A breakpoint is never caught. The
  thread's translator (_set_se_translator) may turn it into a C++ exception
  first; otherwise only a catch(...) of non-/EHs code, the last clause of a
  try block covering the state, takes it.
---------------------------------------------------------------------------*/
static void FindHandlerForForeignException(EX_EH_EXCEPTION_RECORD *exceptionRecord,
                                           EX_EH_REGISTRATION_NODE *registration, void *context,
                                           void *dispatcherContext, const EX_FUNC_INFO *funcInfo, int currentState,
                                           int catchDepth, EX_EH_REGISTRATION_NODE *markerRegistration)
{
    const EX_TRY_BLOCK_MAP_ENTRY *tryBlock;
    unsigned int tryIndex, tryEnd;

    if (exceptionRecord->code == EX_STATUS_BREAKPOINT)
        return;
    /* Vista also passes over a translator equal to EncodePointer(NULL),
       which its own entry points store for "none"; Windows 2000's runtime
       stores NULL. */
    if (ExMsvcrtCurrentTranslator() != NULL && exceptionRecord->code != EX_MANAGED_EXCEPTION_CODE &&
        ExMsvcrtCallSETranslator(exceptionRecord, registration, context, dispatcherContext, funcInfo, catchDepth,
                                 markerRegistration))
        return;

    if (funcInfo->tryBlockCount == 0)
        ExMsvcrtInconsistency();
    tryBlock = GetRangeOfTrysToCheck(funcInfo, catchDepth, currentState, &tryIndex, &tryEnd);
    for (; tryIndex < tryEnd; tryIndex++, tryBlock++) {
        const EX_HANDLER_TYPE *lastHandler;
        if (tryBlock->tryLow > currentState || currentState > tryBlock->tryHigh)
            continue;
        lastHandler = &tryBlock->handlers[tryBlock->catchCount - 1];
        if (IsEllipsisType(lastHandler->type) && !(lastHandler->adjectives & EX_HT_IS_STD_DOT_DOT))
            CatchIt(exceptionRecord, registration, context, dispatcherContext, funcInfo, lastHandler, NULL,
                    tryBlock, catchDepth, markerRegistration);
    }
}

/*---------------------------------------------------------------------------
  FindHandler (0x7088391B): see the header comment.
---------------------------------------------------------------------------*/
static void FindHandler(EX_EH_EXCEPTION_RECORD *exceptionRecord, EX_EH_REGISTRATION_NODE *registration,
                        void *context, void *dispatcherContext, const EX_FUNC_INFO *funcInfo, BOOL recursive,
                        int catchDepth, EX_EH_REGISTRATION_NODE *markerRegistration)
{
    BOOL gotMatch = FALSE;
    int currentState = CurrentState(registration, funcInfo);

    if (currentState < EX_EH_EMPTY_STATE || currentState >= funcInfo->maxState)
        ExMsvcrtInconsistency();

    if (IsCxxRethrow(exceptionRecord)) {
        /* "throw;": the exception the innermost catch block handles. */
        EX_EH_THREAD_STATE *threadState;

        exceptionRecord = (EX_EH_EXCEPTION_RECORD *)*ExMsvcrtCurrentExceptionSlot();
        if (exceptionRecord == NULL)
            return;                               /* nothing to rethrow: let it go on */
        context = *ExMsvcrtCurrentContextSlot();
        if (IsCxxRethrow(exceptionRecord))
            ExMsvcrtInconsistency();              /* a rethrow cannot be current */

        /* A rethrow from the catch block of unexpected(): what it threw must
           match the violated specification, or become std::bad_exception
           when the specification lists that, or end the process. */
        threadState = ExMsvcrtEhThreadState();
        if (threadState->currentExceptionSpecification != NULL) {
            const EX_ES_TYPE_LIST *specification = threadState->currentExceptionSpecification;
            threadState->currentExceptionSpecification = NULL;
            if (!IsInExceptionSpec(exceptionRecord, specification)) {
                int index;
                for (index = 0; index < specification->count; index++) {
                    if (RuntimeTypeInfoEquals(specification->types[index].type, BAD_EXCEPTION_TYPE)) {
                        ExMsvcrt__DestructExceptionObject(exceptionRecord, TRUE);
                        ThrowBadException();
                    }
                }
                ExMsvcrtTerminate();
            }
        }
    }

    if (IsCxxThrow(exceptionRecord)) {
        if (funcInfo->tryBlockCount > 0) {
            unsigned int tryIndex, tryEnd;
            const EX_TRY_BLOCK_MAP_ENTRY *tryBlock =
                GetRangeOfTrysToCheck(funcInfo, catchDepth, currentState, &tryIndex, &tryEnd);

            for (; tryIndex < tryEnd; tryIndex++, tryBlock++) {
                const EX_HANDLER_TYPE *handler;
                int catchesLeft;

                if (tryBlock->tryLow > currentState || currentState > tryBlock->tryHigh)
                    continue;
                handler = tryBlock->handlers;
                for (catchesLeft = tryBlock->catchCount; catchesLeft > 0; catchesLeft--, handler++) {
                    const EX_CATCHABLE_TYPE_ARRAY *catchableTypes = exceptionRecord->throwInfo->catchableTypes;
                    int typeIndex;
                    for (typeIndex = 0; typeIndex < catchableTypes->count; typeIndex++) {
                        const EX_CATCHABLE_TYPE *catchable = catchableTypes->types[typeIndex];
                        if (!TypeMatch(handler, catchable, exceptionRecord->throwInfo))
                            continue;
                        /* A match: the catch block runs. When control comes
                           back, it rethrew -- go on with the next try block. */
                        gotMatch = TRUE;
                        CatchIt(exceptionRecord, registration, context, dispatcherContext, funcInfo, handler,
                                catchable, tryBlock, catchDepth, markerRegistration);
                        goto NextTryBlock;
                    }
                }
            NextTryBlock:
                ;
            }
        }

        /* A translated exception this frame did not catch is destroyed. */
        if (recursive)
            ExMsvcrt__DestructExceptionObject(exceptionRecord, TRUE);

        /* Not caught here, and not allowed out by the function's exception
           specification: unexpected(), as if inside catch(...). */
        if (!gotMatch && FuncInfoMagic(funcInfo) >= EX_EH_MAGIC_HAS_ES && funcInfo->exceptionSpecification != NULL &&
            !IsInExceptionSpec(exceptionRecord, funcInfo->exceptionSpecification)) {
            *ExMsvcrtCurrentExceptionSlot() = exceptionRecord;
            *ExMsvcrtCurrentContextSlot() = context;
            ExMsvcrtUnwindNestedFrames(markerRegistration != NULL ? markerRegistration : registration,
                                       exceptionRecord);
            FrameUnwindToState(registration, dispatcherContext, funcInfo, EX_EH_EMPTY_STATE);
            ExMsvcrtCallUnexpected(funcInfo->exceptionSpecification);
        }
    } else if (funcInfo->tryBlockCount > 0) {
        /* Not a C++ throw. A translator that raised something no C++ code
           understands ends the process. */
        if (recursive)
            ExMsvcrtTerminate();
        FindHandlerForForeignException(exceptionRecord, registration, context, dispatcherContext, funcInfo,
                                       currentState, catchDepth, markerRegistration);
    }

    /* The recorded specification is consumed by the rethrow it belongs to. */
    if (ExMsvcrtEhThreadState()->currentExceptionSpecification != NULL)
        ExMsvcrtInconsistency();
}

/*---------------------------------------------------------------------------
  __InternalCxxFrameHandler (0x70883896): see the header comment. Called by
  __CxxFrameHandler2/3 (exmsvcrt_cxxeh.S) and by the guard registrations.
---------------------------------------------------------------------------*/
int __cdecl ExMsvcrtInternalCxxFrameHandler(EX_EH_EXCEPTION_RECORD *exceptionRecord,
                                            EX_EH_REGISTRATION_NODE *registration, void *context,
                                            void *dispatcherContext, const EX_FUNC_INFO *funcInfo,
                                            int catchDepth, EX_EH_REGISTRATION_NODE *markerRegistration,
                                            BOOL recursive)
{
    /* A function built with /EHs sees only C++ exceptions (and a rethrow
       in progress, and unwind consolidation). */
    if (ExMsvcrtEhThreadState()->rethrowInProgress == 0 && exceptionRecord->code != EX_EH_EXCEPTION_NUMBER &&
        exceptionRecord->code != EX_STATUS_UNWIND_CONSOLIDATE && FuncInfoMagic(funcInfo) >= EX_EH_MAGIC_NUMBER3 &&
        (funcInfo->ehFlags & EX_FI_EHS_FLAG) != 0)
        return EX_EXCEPTION_CONTINUE_SEARCH;

    if (exceptionRecord->flags & EX_EXCEPTION_UNWIND) {
        /* Unwinding: destroy the function's objects -- unless the node
           belongs to a catch block's guard (catch depth > 0), whose
           function the catch block's own handler unwinds. */
        if (funcInfo->maxState != 0 && catchDepth == 0)
            FrameUnwindToState(registration, dispatcherContext, funcInfo, EX_EH_EMPTY_STATE);
        return EX_EXCEPTION_CONTINUE_SEARCH;
    }

    if (funcInfo->tryBlockCount != 0 ||
        (FuncInfoMagic(funcInfo) >= EX_EH_MAGIC_HAS_ES && funcInfo->exceptionSpecification != NULL)) {
        /* A throw by a newer runtime brings its own handler. */
        if (exceptionRecord->code == EX_EH_EXCEPTION_NUMBER && exceptionRecord->parameterCount >= 3 &&
            exceptionRecord->magicNumber > EX_EH_MAGIC_NUMBER3 &&
            exceptionRecord->throwInfo->forwardCompatibility != NULL) {
            typedef int (__cdecl *EX_FORWARD_HANDLER)(EX_EH_EXCEPTION_RECORD *, EX_EH_REGISTRATION_NODE *, void *,
                                                      void *, const EX_FUNC_INFO *, int, EX_EH_REGISTRATION_NODE *,
                                                      BOOL);
            return ((EX_FORWARD_HANDLER)exceptionRecord->throwInfo->forwardCompatibility)(
                exceptionRecord, registration, context, dispatcherContext, funcInfo, catchDepth,
                markerRegistration, recursive & 0xFF);
        }
        FindHandler(exceptionRecord, registration, context, dispatcherContext, funcInfo, recursive & 0xFF,
                    catchDepth, markerRegistration);
    }
    return EX_EXCEPTION_CONTINUE_SEARCH;
}

/*===========================================================================
  Exported helpers.
===========================================================================*/

/* __uncaught_exception (0x70886798): is the thread destroying objects
   because of an exception (std::uncaught_exception)? */
int __cdecl ExMsvcrt__uncaught_exception(void)
{
    return ExMsvcrtEhThreadState()->processingThrow != 0;
}

/*---------------------------------------------------------------------------
  The helpers of managed (C++/CLI) catch blocks, which run as CLR filters
  and handlers instead of funclets (frame.cpp's __Cxx* functions).
  exceptionPointer is the address of the EXCEPTION_RECORD pointer; storage
  is __CxxQueryExceptionSize() bytes the caller provides: the catch block's
  frame-info link and the exception and context it replaced as current.
---------------------------------------------------------------------------*/
#define MANAGED_STORAGE_SAVED_EXCEPTION 2       /* in pointers, after the link */
#define MANAGED_STORAGE_SAVED_CONTEXT   3
#define MANAGED_STORAGE_SIZE            0x10
#define MANAGED_STORAGE_NOT_REGISTERED  ((void *)-1)

/* __CxxExceptionFilter (0x708B2D26): would a catch of this type and these
   adjectives take the exception? When it does and catchObject is given,
   the catch object is built there. */
int __cdecl ExMsvcrt__CxxExceptionFilter(void *exceptionPointer, void *type, int adjectives, void *catchObject)
{
    EX_EH_EXCEPTION_RECORD *record;
    EX_HANDLER_TYPE handler;
    const EX_CATCHABLE_TYPE_ARRAY *catchableTypes;
    int index;

    if (exceptionPointer == NULL)
        return 0;
    record = *(EX_EH_EXCEPTION_RECORD **)exceptionPointer;

    if (IsEllipsisType((const EX_TYPE_DESCRIPTOR *)type) &&
        (record->code == EX_MANAGED_EXCEPTION_CODE || !(adjectives & EX_HT_IS_STD_DOT_DOT))) {
        /* catch(...): anything but a rethrow of nothing */
        if (IsCxxRethrow(record) && *ExMsvcrtCurrentExceptionSlot() == NULL)
            return 0;
        ExMsvcrtEhThreadState()->processingThrow++;
        return 1;
    }

    if (!IsCxxThrow(record))
        return 0;
    if (record->throwInfo == NULL) {
        record = (EX_EH_EXCEPTION_RECORD *)*ExMsvcrtCurrentExceptionSlot();
        if (record == NULL)
            return 0;
    }
    handler.adjectives = (unsigned int)adjectives | EX_HT_IS_COMPLUS_EH;
    handler.type = (EX_TYPE_DESCRIPTOR *)type;
    handler.catchObjectDisplacement = 0;
    handler.handlerAddress = NULL;
    catchableTypes = record->throwInfo->catchableTypes;
    for (index = 0; index < catchableTypes->count; index++) {
        const EX_CATCHABLE_TYPE *catchable = catchableTypes->types[index];
        if (TypeMatch(&handler, catchable, record->throwInfo)) {
            ExMsvcrtEhThreadState()->processingThrow++;
            if (catchObject != NULL)
                BuildCatchObject(record, (EX_EH_REGISTRATION_NODE *)catchObject, &handler, catchable);
            return 1;
        }
    }
    return 0;
}

/* __CxxRegisterExceptionObject (0x708B2966): a managed catch block starts --
   the exception becomes current and goes on the chain. */
int __cdecl ExMsvcrt__CxxRegisterExceptionObject(void *exceptionPointer, void *storage)
{
    void **slots = (void **)storage;
    EX_EH_EXCEPTION_RECORD *record;
    EX_EH_THREAD_STATE *threadState;

    if (exceptionPointer == NULL || (record = *(EX_EH_EXCEPTION_RECORD **)exceptionPointer) == NULL) {
        slots[MANAGED_STORAGE_SAVED_EXCEPTION] = MANAGED_STORAGE_NOT_REGISTERED;
        slots[MANAGED_STORAGE_SAVED_CONTEXT] = MANAGED_STORAGE_NOT_REGISTERED;
    } else {
        void **currentExceptionSlot = ExMsvcrtCurrentExceptionSlot();
        void **currentContextSlot = ExMsvcrtCurrentContextSlot();
        if (IsCxxRethrow(record))
            record = (EX_EH_EXCEPTION_RECORD *)*currentExceptionSlot;
        CreateFrameInfo((EX_FRAME_INFO *)storage, record->exceptionObject);
        slots[MANAGED_STORAGE_SAVED_EXCEPTION] = *currentExceptionSlot;
        slots[MANAGED_STORAGE_SAVED_CONTEXT] = *currentContextSlot;
        *currentExceptionSlot = record;
    }
    threadState = ExMsvcrtEhThreadState();
    threadState->processingThrow--;
    if (threadState->processingThrow < 0)
        threadState->processingThrow = 0;
    return 1;
}

/* __CxxDetectRethrow (0x708B2A16): is the exception a "throw;"? */
int __cdecl ExMsvcrt__CxxDetectRethrow(void *exceptionPointer)
{
    if (exceptionPointer != NULL && IsCxxRethrow(*(EX_EH_EXCEPTION_RECORD **)exceptionPointer)) {
        ExMsvcrtEhThreadState()->processingThrow++;
        return 1;
    }
    return 0;
}

/* __CxxUnregisterExceptionObject (0x708B2A6C): a managed catch block ends --
   off the chain, the object destroyed unless rethrown or still referenced,
   the previous exception current again. */
void __cdecl ExMsvcrt__CxxUnregisterExceptionObject(void *storage, int rethrow)
{
    void **slots = (void **)storage;
    void **currentExceptionSlot;
    EX_EH_EXCEPTION_RECORD *record;

    if (slots[MANAGED_STORAGE_SAVED_EXCEPTION] == MANAGED_STORAGE_NOT_REGISTERED)
        return;
    FindAndUnlinkFrame((EX_FRAME_INFO *)storage);
    currentExceptionSlot = ExMsvcrtCurrentExceptionSlot();
    record = (EX_EH_EXCEPTION_RECORD *)*currentExceptionSlot;
    if (rethrow == 0 && IsCxxThrow(record) && IsExceptionObjectToBeDestroyed(record->exceptionObject))
        ExMsvcrt__DestructExceptionObject(record, TRUE);
    record = (EX_EH_EXCEPTION_RECORD *)*currentExceptionSlot;
    if (IsCxxThrow(record) && rethrow != 0)
        ExMsvcrtEhThreadState()->processingThrow--;
    *currentExceptionSlot = slots[MANAGED_STORAGE_SAVED_EXCEPTION];
    *ExMsvcrtCurrentContextSlot() = slots[MANAGED_STORAGE_SAVED_CONTEXT];
}

/* __CxxQueryExceptionSize (0x708B2B32): the storage the two above need. */
int __cdecl ExMsvcrt__CxxQueryExceptionSize(void)
{
    return MANAGED_STORAGE_SIZE;
}

/* __CxxCallUnwindDtor / __CxxCallUnwindDelDtor / __CxxCallUnwindVecDtor
   (0x708B2B3B / 0x708B2B7C / 0x708B2BBE): a destructor, a deleting
   destructor, an array destructor called while unwinding, as the
   unwind actions are (__FrameUnwindFilter). */
typedef void (__thiscall *EX_DESTRUCTOR)(void *object);
typedef void (__cdecl *EX_DELETING_DESTRUCTOR)(void *object);
typedef void (__stdcall *EX_VECTOR_DESTRUCTOR_ITERATOR)(void *array, SIZE_T elementSize, int count,
                                                        EX_DESTRUCTOR destructor);

void __cdecl ExMsvcrt__CxxCallUnwindDtor(EX_DESTRUCTOR destructor, void *object)
{
    __try {
        destructor(object);
    } __except (FrameUnwindFilter(_exception_info())) {
    }
}

void __cdecl ExMsvcrt__CxxCallUnwindDelDtor(EX_DELETING_DESTRUCTOR destructor, void *object)
{
    __try {
        destructor(object);
    } __except (FrameUnwindFilter(_exception_info())) {
    }
}

void __cdecl ExMsvcrt__CxxCallUnwindVecDtor(EX_VECTOR_DESTRUCTOR_ITERATOR iterator, void *array,
                                            SIZE_T elementSize, int count, EX_DESTRUCTOR destructor)
{
    __try {
        iterator(array, elementSize, count, destructor);
    } __except (FrameUnwindFilter(_exception_info())) {
    }
}

/*===========================================================================
  Constructors Windows 2000's msvcrt lacks (Windows XP and Vista export
  them). The objects are Windows 2000's classes: exception's layout and
  constructors, bad_cast's and bad_typeid's virtual function tables.
===========================================================================*/

/* private: bad_cast::bad_cast(const char * const *) -- the old constructor,
   taking the address of the message. */
void *__thiscall ExMsvcrt_bad_cast_from_message_address(void *self, const char *const *message)
{
    RuntimeExceptionConstruct(self, message);
    *(const void **)self = RuntimeBadCastVftable;
    return self;
}

/* public: bad_cast::bad_cast(const char *) */
void *__thiscall ExMsvcrt_bad_cast_from_message(void *self, const char *message)
{
    RuntimeExceptionConstruct(self, &message);
    *(const void **)self = RuntimeBadCastVftable;
    return self;
}

/* bad_cast's default constructor closure: bad_cast("bad cast"). */
void __thiscall ExMsvcrt_bad_cast_default(void *self)
{
    ExMsvcrt_bad_cast_from_message(self, "bad cast");
}

/* bad_typeid's default constructor closure: bad_typeid("bad typeid"). */
void __thiscall ExMsvcrt_bad_typeid_default(void *self)
{
    RuntimeBadTypeidConstruct(self, "bad typeid");
}

/* public: exception::exception(const char * const &, int) -- keeps the
   message pointer itself (nothing copied, nothing to free). */
void *__thiscall ExMsvcrt_exception_from_message_no_copy(void *self, const char *const *message, int unused)
{
    EX_BAD_EXCEPTION *object = (EX_BAD_EXCEPTION *)self;   /* exception's layout */
    (void)unused;
    object->vftable = (const void *const *)RuntimeExceptionVftable;
    object->whatText = *message;
    object->freeWhatText = 0;
    return self;
}
