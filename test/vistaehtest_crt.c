/*===========================================================================
  vistaehtest_crt.c -- what Microsoft's static C runtime library gives every
  program, for VISTAEHT.EXE (vistaehtest.c), which is built without it:

    type_info's virtual function table   the RTTI type descriptors the C++
                                          parts' catch clauses use point at
                                          it (no msvcrt.dll exports it)
    __security_cookie and its check      what the EH4 frames' scope tables
                                          and EH cookies are XORed with
    _except_handler4                     the handler of an EH4 frame: the
                                          program's cookie and check passed
                                          to msvcrt's _except_handler4_common

  Compiled normally (this file's own code has no __try blocks).
===========================================================================*/
#include "excore.h"

__declspec(dllimport) VOID  WINAPI ExitProcess(UINT);
__declspec(dllimport) DWORD WINAPI GetTickCount(void);
__declspec(dllimport) DWORD WINAPI GetCurrentProcessId(void);
__declspec(dllimport) DWORD WINAPI GetCurrentThreadId(void);

/* msvcrt.dll's Visual C++ 2005 structured exception handler. */
typedef void (__fastcall *COOKIE_CHECK)(ULONG_PTR cookie);
__declspec(dllimport) int __cdecl _except_handler4_common(ULONG_PTR *cookiePointer, COOKIE_CHECK cookieCheck,
                                                          void *exceptionRecord, void *establisherFrame,
                                                          void *contextRecord, void *dispatcherContext);

static void __thiscall TypeInfoDestructor(void *self) { (void)self; }
__attribute__((used)) const void *const TypeInfoVftable[] __asm__("??_7type_info@@6B@") = {
    (const void *)TypeInfoDestructor
};

#define DEFAULT_SECURITY_COOKIE     0xBB40E64EUL
#define STATUS_STACK_BUFFER_OVERRUN 0xC0000409UL

ULONG_PTR __security_cookie = DEFAULT_SECURITY_COOKIE;

/* A cookie of this run (Visual C++'s __security_init_cookie mixes more in;
   for the test it only has to differ from the default). */
void VistaEhInitializeSecurityCookie(void)
{
    ULONG_PTR cookie = DEFAULT_SECURITY_COOKIE ^ (GetTickCount() << 8) ^ GetCurrentProcessId() ^
                       (GetCurrentThreadId() << 16);
    if (cookie == DEFAULT_SECURITY_COOKIE)
        cookie++;
    __security_cookie = cookie;
}

/* A cookie that does not match means the frame was overwritten. */
void __fastcall __security_check_cookie(ULONG_PTR cookie)
{
    if (cookie != __security_cookie)
        ExitProcess(STATUS_STACK_BUFFER_OVERRUN);
}

int __cdecl _except_handler4(void *exceptionRecord, void *establisherFrame, void *contextRecord,
                             void *dispatcherContext)
{
    return _except_handler4_common(&__security_cookie, __security_check_cookie, exceptionRecord, establisherFrame,
                                   contextRecord, dispatcherContext);
}
