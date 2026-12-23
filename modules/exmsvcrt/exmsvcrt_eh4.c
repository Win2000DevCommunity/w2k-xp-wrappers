/*===========================================================================
  exmsvcrt_eh4.c -- _except_handler4_common, Windows Vista's structured
  exception handler for frames built by Visual C++ 2005 and later
  (ExMsvcrt.dll).

  WHY
  ---
  A function with __try / __except / __finally links an EH4 registration at
  fs:[0]. Its handler is _except_handler4, a small routine the compiler's
  static library puts in the program; it calls the C runtime's
  _except_handler4_common with the program's own security cookie and cookie
  check. Windows 2000's msvcrt.dll has only _except_handler3 (Visual C++
  6's frames), so a program built for Vista with the system runtime -- the
  Direct3D shader compiler, InkBall -- does not load.

  WHAT
  ----
  Vista SP2's code (msvcrt.dll 7.0.6002, chandler4.c, 0x70885048). The EH4
  registration keeps the address of its scope table XORed with the image's
  security cookie, and the frame keeps a cookie of its own (the "EH cookie",
  and with /GS the stack cookie too) that is checked before anything is
  run and again after filters and __finally blocks ran -- so a stack
  overrun cannot aim the handler at code of the attacker's choice. Then, as
  in every Microsoft SEH frame:
    - dispatching: from the current try level outwards, each __except's
      filter is called with the function's frame in EBP. -1 resumes at the
      fault, 0 goes on outwards, 1 runs that __except block: a C++
      exception's object is destroyed first, the frames above are unwound
      (RtlUnwind), then the try levels inside this one (their __finally
      blocks), and the handler entered (it does not return);
    - unwinding: every active try level's __finally block, innermost first.

  The routines that set EBP, call RtlUnwind and run the __finally blocks are
  in exmsvcrt_eh4.S.
===========================================================================*/
#include "excore.h"
#include "exmsvcrt_eh.h"

/* The program's cookie check (__security_check_cookie): ECX = the cookie,
   never returns on a mismatch. */
typedef void (__fastcall *EX_COOKIE_CHECK)(ULONG_PTR cookie);

/* exmsvcrt_eh4.S */
LONG __fastcall ExMsvcrtEh4CallFilterFunc(void *filter, BYTE *framePointer);
__declspec(noreturn) void __fastcall ExMsvcrtEh4TransferToHandler(void *handler, BYTE *framePointer);
void __fastcall ExMsvcrtEh4GlobalUnwind(EX_EXCEPTION_REGISTRATION_RECORD *registration);
void __fastcall ExMsvcrtEh4LocalUnwind(EX_EXCEPTION_REGISTRATION_RECORD *registration, ULONG targetLevel,
                                       BYTE *framePointer, ULONG_PTR *cookiePointer);

/* The frame's cookies: the stack cookie when the function has one, and
   always the EH cookie, each stored XORed with an address in the frame. */
static void ValidateLocalCookies(EX_COOKIE_CHECK cookieCheck, const EX_EH4_SCOPETABLE *scopeTable,
                                 BYTE *framePointer)
{
    if (scopeTable->gsCookieOffset != EX_EH4_NO_GS_COOKIE)
        cookieCheck(*(ULONG_PTR *)(framePointer + (LONG)scopeTable->gsCookieOffset) ^
                    (ULONG_PTR)(framePointer + (LONG)scopeTable->gsCookieXorOffset));
    cookieCheck(*(ULONG_PTR *)(framePointer + (LONG)scopeTable->ehCookieOffset) ^
                (ULONG_PTR)(framePointer + (LONG)scopeTable->ehCookieXorOffset));
}

int __cdecl ExMsvcrt_except_handler4_common(ULONG_PTR *cookiePointer, EX_COOKIE_CHECK cookieCheck,
                                            EX_EH_EXCEPTION_RECORD *exceptionRecord,
                                            EX_EXCEPTION_REGISTRATION_RECORD *establisherFrame,
                                            void *contextRecord, void *dispatcherContext)
{
    /* The handler is given the SubRecord; the registration starts two
       pointers before it, and the function's frame pointer (EBP) follows
       it. */
    EX_EH4_EXCEPTION_REGISTRATION_RECORD *registration =
        (EX_EH4_EXCEPTION_REGISTRATION_RECORD *)((BYTE *)establisherFrame -
                                                  __builtin_offsetof(EX_EH4_EXCEPTION_REGISTRATION_RECORD,
                                                                     subRecord));
    BYTE *framePointer = (BYTE *)(registration + 1);
    const EX_EH4_SCOPETABLE *scopeTable =
        (const EX_EH4_SCOPETABLE *)(registration->encodedScopeTable ^ *cookiePointer);
    EX_EXCEPTION_POINTERS exceptionPointers;
    BOOL revalidate = FALSE;
    int disposition = EX_EXCEPTION_CONTINUE_SEARCH;

    (void)dispatcherContext;
    ValidateLocalCookies(cookieCheck, scopeTable, framePointer);

    if ((exceptionRecord->flags & EX_EXCEPTION_UNWIND) == 0) {
        /* Dispatching. GetExceptionInformation() in a filter reads the
           pointers kept in the registration. */
        ULONG tryLevel, enclosingLevel;

        exceptionPointers.exceptionRecord = exceptionRecord;
        exceptionPointers.contextRecord = contextRecord;
        registration->exceptionPointers = &exceptionPointers;

        for (tryLevel = registration->tryLevel; tryLevel != EX_EH4_TOPMOST_TRY_LEVEL; tryLevel = enclosingLevel) {
            const EX_EH4_SCOPETABLE_RECORD *scope = &scopeTable->records[tryLevel];
            enclosingLevel = scope->enclosingLevel;
            if (scope->filterFunction != NULL) {
                LONG filterResult = ExMsvcrtEh4CallFilterFunc(scope->filterFunction, framePointer);
                revalidate = TRUE;
                if (filterResult < 0) {
                    disposition = EX_EXCEPTION_CONTINUE_EXECUTION;
                    break;
                }
                if (filterResult > 0) {
                    /* This __except takes it. A C++ object entered by
                       __except is destroyed here (nothing else would). */
                    if (exceptionRecord->code == EX_EH_EXCEPTION_NUMBER)
                        ExMsvcrt__DestructExceptionObject(exceptionRecord, TRUE);
                    ExMsvcrtEh4GlobalUnwind(&registration->subRecord);
                    if (registration->tryLevel != tryLevel)
                        ExMsvcrtEh4LocalUnwind(&registration->subRecord, tryLevel, framePointer, cookiePointer);
                    /* The enclosing level guards the __except block. */
                    registration->tryLevel = enclosingLevel;
                    ValidateLocalCookies(cookieCheck, scopeTable, framePointer);
                    ExMsvcrtEh4TransferToHandler(scope->handlerAddress, framePointer);
                }
            }
        }
    } else if (registration->tryLevel != EX_EH4_TOPMOST_TRY_LEVEL) {
        /* Unwinding through the function: its __finally blocks. */
        ExMsvcrtEh4LocalUnwind(&registration->subRecord, EX_EH4_TOPMOST_TRY_LEVEL, framePointer, cookiePointer);
        revalidate = TRUE;
    }

    /* Filters and __finally blocks ran: check that they left the frame's
       cookies intact. */
    if (revalidate)
        ValidateLocalCookies(cookieCheck, scopeTable, framePointer);
    return disposition;
}
