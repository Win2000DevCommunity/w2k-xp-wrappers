/*===========================================================================
  exmsvcrt_sse2math.c -- Windows XP's SSE2 math routines in the C runtime:
  _set_SSE2_enable, and ceil, floor, modf, atan, exp, log, log10 and pow
  (with the _CI forms) choosing between Windows 2000's own x87 code and
  Windows XP's SSE2 code exactly as Windows XP's msvcrt.dll chooses.

  WINDOWS XP'S DESIGN (msvcrt.dll 7.0.2600.5512, read with its symbols)

  Windows XP's C runtime carries two implementations of eight math
  routines: the x87 ones every msvcrt.dll has (__ceil_default,
  __CIexp_default, ...) and SSE2 ones (__ceil_pentium4 77C502F0,
  __atan_pentium4 77C50D98, __exp_pentium4 77C514E8, __log_pentium4
  77C519B8, __log10_pentium4 77C51C38, __pow_pentium4 77C51ED9, ...).
  Each exported name -- ceil, floor, modf, atan, _CIatan, exp, _CIexp, log,
  _CIlog, log10, _CIlog10, pow, _CIpow -- is a small dispatcher (_ceil
  77C502B0, _CIatan 77C4CC40, ...) that takes the SSE2 routine only when

      __use_sse2_mathfcns is set,
      the SSE control register masks every exception (MXCSR & 0x1F80 is
      0x1F80), and
      the x87 control word masks every exception (CW & 0x7F is 0x7F),

  and the x87 routine otherwise. __use_sse2_mathfcns starts at 0: XP's
  start-up code (___sse2_available_init 77C5022A) only records whether the
  processor can run SSE2 -- CPUID function 1 reports it (EDX bit 26) and an
  SSE2 instruction (MOVAPD) executed under an exception handler does not
  fault, which it does when the system has not enabled the SSE state -- in
  __sse2_available. A program turns the SSE2 routines on with
  _set_SSE2_enable (77C50285), which sets __use_sse2_mathfcns to
  `flag ? __sse2_available : 0` and returns that new setting.

  The SSE2 routines report special cases -- a NaN argument, a pole, a
  domain error, an overflow, an underflow -- to __libm_error_support
  (77C54A65) with a code naming the case. It fills a struct _exception
  (type, function name, arguments, the proposed result), hands it to the
  program's _matherr when the program registered one (__setusermatherr),
  sets errno -- EDOM for a domain error, ERANGE for a pole or an overflow --
  when that _matherr does not claim the case, and returns the result
  _matherr left, through the x87 unit as XP's code does (a signalling NaN
  comes back quiet).

  WHAT THIS MODULE DOES ON WINDOWS 2000

  Windows 2000's msvcrt.dll (6.1) has only the x87 routines. The augmented
  msvcrt.dll repoints its thirteen math exports and __setusermatherr here
  (tools/augment_sysrepl_office.py, MSVCRT_REDIRECTS) and keeps the
  original code of entry N at the ordinal-only alias
  EX_MSVCRT_FIRST_ALIAS_ORDINAL + N; it exports _set_SSE2_enable from here
  too. ExMsvcrt then answers as Windows XP's msvcrt does:

    * the dispatchers (exmsvcrt_sse2math.S) apply XP's three conditions and
      run either Windows 2000's own x87 routine -- so a program that never
      calls _set_SSE2_enable gets exactly what Windows 2000 always gave it --
      or Windows XP's SSE2 routine;
    * the SSE2 routines are Windows XP's, instruction for instruction
      (exmsvcrt_sse2math.S), with their constant tables, and are held to
      XP's msvcrt answer for answer -- results, NaN payloads, errno,
      _matherr calls and the SSE and x87 status flags -- in the CPU emulator
      (test/host/exmsvcrt_sse2math_hosttest.py);
    * _set_SSE2_enable and the SSE2 detection are XP's;
    * __libm_error_support is XP's (ExMsvcrtLibmErrorSupport below), with
      errno the program's own (Windows 2000 msvcrt's _errno) and the
      _matherr the program registered through __setusermatherr, which
      ExMsvcrt records before handing the registration on to Windows 2000's
      own routine (whose x87 code reports its errors to it as before).
===========================================================================*/
#include "excore.h"

/*---------------------------------------------------------------------------
  What ExMsvcrt uses of the system.
---------------------------------------------------------------------------*/
__declspec(dllimport) HMODULE WINAPI GetModuleHandleA(LPCSTR moduleName);
__declspec(dllimport) FARPROC WINAPI GetProcAddress(HMODULE module, LPCSTR procName);

typedef struct _EX_MSVCRT_MEMORY_REGION {
    PVOID  BaseAddress;
    PVOID  AllocationBase;
    DWORD  AllocationProtect;
    SIZE_T RegionSize;
    DWORD  State;
    DWORD  Protect;
    DWORD  Type;
} EX_MSVCRT_MEMORY_REGION;
__declspec(dllimport) SIZE_T WINAPI VirtualQuery(const void *address, EX_MSVCRT_MEMORY_REGION *region,
                                                  SIZE_T size);

/* The program's errno: Windows 2000 msvcrt's own, per thread. */
__declspec(dllimport) int * __cdecl _errno(void);

#define EX_MSVCRT_EDOM   33     /* argument outside the function's domain */
#define EX_MSVCRT_ERANGE 34     /* result too large (or a pole)           */

/*---------------------------------------------------------------------------
  The redirected msvcrt exports.

  The ORDER is a contract with tools/augment_sysrepl_office.py
  (MSVCRT_REDIRECTS): the augmented msvcrt.dll keeps the original code of
  entry N at the ordinal-only alias EX_MSVCRT_FIRST_ALIAS_ORDINAL + N, and
  exmsvcrt_sse2math.S jumps through g_exMsvcrtOriginalMathRoutine[N]. Never
  reorder; append only, in all three places.
---------------------------------------------------------------------------*/
#define EX_MSVCRT_FIRST_ALIAS_ORDINAL 1100

typedef enum _EX_MSVCRT_REDIRECT {
    ExMsvcrtRedirectCeil = 0,
    ExMsvcrtRedirectFloor,
    ExMsvcrtRedirectModf,
    ExMsvcrtRedirectAtan,
    ExMsvcrtRedirectCIatan,
    ExMsvcrtRedirectExp,
    ExMsvcrtRedirectCIexp,
    ExMsvcrtRedirectLog,
    ExMsvcrtRedirectCIlog,
    ExMsvcrtRedirectLog10,
    ExMsvcrtRedirectCIlog10,
    ExMsvcrtRedirectPow,
    ExMsvcrtRedirectCIpow,
    ExMsvcrtRedirectSetUserMatherr,
    ExMsvcrtRedirectCount
} EX_MSVCRT_REDIRECT;

static const char *const kExMsvcrtRedirectNames[ExMsvcrtRedirectCount] = {
    "ceil", "floor", "modf", "atan", "_CIatan", "exp", "_CIexp", "log", "_CIlog", "log10", "_CIlog10",
    "pow", "_CIpow", "__setusermatherr"
};

/*---------------------------------------------------------------------------
  State the dispatchers (exmsvcrt_sse2math.S) read. Windows XP's names:
  __sse2_available, __use_sse2_mathfcns.
---------------------------------------------------------------------------*/

/* 1 when the processor runs SSE2 and the system has its state enabled. */
int g_exMsvcrtSse2Available = 0;

/* 1 when _set_SSE2_enable turned XP's SSE2 routines on (starts off, as on XP). */
int g_exMsvcrtUseSse2MathRoutines = 0;

/* Windows 2000's own routine behind each redirected export (entry N is
   redirect N), found once when the module is loaded. */
void *g_exMsvcrtOriginalMathRoutine[ExMsvcrtRedirectCount];

/*===========================================================================
  SSE2 detection -- Windows XP's ___sse2_available_init (77C5022A).

  CPUID is used only when the EFLAGS ID bit can be toggled (the processor
  has the instruction); function 1 reports SSE2 in EDX bit 26. A processor
  that has SSE2 still cannot run it until the system enables the SSE state
  (CR4.OSFXSR): XP's msvcrt therefore executes one SSE2 instruction --
  MOVAPD xmm0, xmm1, as XP's 77C501F0 does -- under an exception handler and
  counts SSE2 as available only when it does not fault.
===========================================================================*/
#define EX_MSVCRT_EFLAGS_ID        0x00200000u
#define EX_MSVCRT_CPUID_EDX_SSE2   0x04000000u

/* EDX of CPUID function 1, or 0 when the processor has no CPUID. */
static DWORD ExMsvcrtpProcessorFeatureBits(void)
{
    DWORD flagsBefore, flagsAfter, featureBits = 0;

    __asm__ volatile (
        "pushfl\n\t"
        "popl %0\n\t"
        "movl %0, %%eax\n\t"
        "xorl %2, %%eax\n\t"
        "pushl %%eax\n\t"
        "popfl\n\t"
        "pushfl\n\t"
        "popl %1\n\t"
        "pushl %0\n\t"
        "popfl\n\t"
        : "=&r"(flagsBefore), "=&r"(flagsAfter)
        : "i"(EX_MSVCRT_EFLAGS_ID)
        : "eax", "cc");
    if (((flagsBefore ^ flagsAfter) & EX_MSVCRT_EFLAGS_ID) == 0)
        return 0;                                   /* no CPUID instruction */
    __asm__ volatile ("cpuid" : "=d"(featureBits) : "a"(1) : "ebx", "ecx");
    return featureBits;
}

/*
 * The exception registration ExMsvcrtpSse2InstructionRuns links at fs:[0]
 * while it executes the SSE2 instruction:
 *
 *     +0  next registration        +12 EBP to resume with
 *     +4  ExMsvcrtpProbeHandler     +16 where to resume
 *     +8  ESP to resume with        +20 1 when the instruction faulted
 */
typedef struct _EX_MSVCRT_PROBE_REGISTRATION {
    struct _EX_MSVCRT_PROBE_REGISTRATION *Next;
    PVOID Handler;
    ULONG ResumeStack;
    ULONG ResumeFrame;
    ULONG ResumeAddress;
    ULONG Faulted;
} EX_MSVCRT_PROBE_REGISTRATION;

#define EX_MSVCRT_EXCEPTION_UNWINDING 0x00000006u   /* EXCEPTION_UNWINDING | EXCEPTION_EXIT_UNWIND */
#define EX_MSVCRT_CONTEXT_EBP         0xB4u         /* i386 CONTEXT offsets */
#define EX_MSVCRT_CONTEXT_EIP         0xB8u
#define EX_MSVCRT_CONTEXT_ESP         0xC4u

/* Not static: the probe below names it. A fault (an illegal instruction:
   the SSE state is off) is recorded and execution resumes after the
   instruction with the probe's own stack and frame; unwinds pass through. */
int __cdecl ExMsvcrtpProbeHandler(const DWORD *exceptionRecord, EX_MSVCRT_PROBE_REGISTRATION *registration,
                                  BYTE *context, PVOID dispatcherContext)
{
    (void)dispatcherContext;
    if ((exceptionRecord[1] & EX_MSVCRT_EXCEPTION_UNWINDING) != 0)
        return 1;                                   /* ExceptionContinueSearch    */
    registration->Faulted = 1;
    *(ULONG *)(context + EX_MSVCRT_CONTEXT_ESP) = registration->ResumeStack;
    *(ULONG *)(context + EX_MSVCRT_CONTEXT_EBP) = registration->ResumeFrame;
    *(ULONG *)(context + EX_MSVCRT_CONTEXT_EIP) = registration->ResumeAddress;
    return 0;                                       /* ExceptionContinueExecution */
}

/* 1 when MOVAPD xmm0, xmm1 runs, 0 when it faults. */
__attribute__((naked, target("sse2"))) static int __cdecl ExMsvcrtpSse2InstructionRuns(void)
{
    __asm__ volatile (
        "pushl %ebp\n\t"
        "movl %esp, %ebp\n\t"
        "subl $24, %esp\n\t"                        /* the registration          */
        "movl %fs:0, %eax\n\t"
        "movl %eax, 0(%esp)\n\t"                    /* Next                      */
        "movl $_ExMsvcrtpProbeHandler, 4(%esp)\n\t"
        "movl %esp, 8(%esp)\n\t"                    /* ResumeStack               */
        "movl %ebp, 12(%esp)\n\t"                   /* ResumeFrame               */
        "movl $1f, 16(%esp)\n\t"                    /* ResumeAddress             */
        "movl $0, 20(%esp)\n\t"                     /* Faulted                   */
        "movl %esp, %fs:0\n\t"                      /* linked                    */
        "movapd %xmm1, %xmm0\n"                     /* XP's probe instruction    */
        "1:\n\t"
        "movl 0(%esp), %ecx\n\t"
        "movl %ecx, %fs:0\n\t"                      /* unlinked                  */
        "movl 20(%esp), %eax\n\t"
        "xorl $1, %eax\n\t"                         /* ran: 1, faulted: 0        */
        "movl %ebp, %esp\n\t"
        "popl %ebp\n\t"
        "ret\n");
}

/*===========================================================================
  _set_SSE2_enable -- Windows XP's (77C50285).

  Turns XP's SSE2 math routines on (flag nonzero) or off and returns the new
  setting: 1 only when they are on, which they can be only on a processor
  and system that run SSE2.
===========================================================================*/
int __cdecl ExMsvcrt_set_SSE2_enable(int flag)
{
    g_exMsvcrtUseSse2MathRoutines = flag ? g_exMsvcrtSse2Available : 0;
    return g_exMsvcrtUseSse2MathRoutines;
}

/*===========================================================================
  __setusermatherr: the program's _matherr.

  A program that defines _matherr registers it through __setusermatherr
  (its start-up code does). Windows XP's (77C4D695) keeps it in
  _pusermatherr, where __libm_error_support finds it (XP's __matherr
  77C4D6B0 calls it when it is set and answers 0 otherwise). Here the
  registration is recorded for ExMsvcrtLibmErrorSupport and handed on to
  Windows 2000's own __setusermatherr, whose x87 routines report their
  errors to it as before.
===========================================================================*/
typedef struct _EX_MSVCRT_EXCEPTION {           /* struct _exception (math.h) */
    int     type;                               /* _DOMAIN, _SING, ...        */
    char   *name;                               /* the function's name        */
    double  arg1;
    double  arg2;
    double  retval;                             /* the result to return       */
} EX_MSVCRT_EXCEPTION;

typedef int (__cdecl *EX_MSVCRT_MATHERR)(EX_MSVCRT_EXCEPTION *exception);
typedef void (__cdecl *EX_MSVCRT_SET_USER_MATHERR)(EX_MSVCRT_MATHERR matherr);

static EX_MSVCRT_MATHERR g_exMsvcrtUserMatherr = NULL;

void __cdecl ExMsvcrt__setusermatherr(EX_MSVCRT_MATHERR matherr)
{
    EX_MSVCRT_SET_USER_MATHERR original =
        (EX_MSVCRT_SET_USER_MATHERR)g_exMsvcrtOriginalMathRoutine[ExMsvcrtRedirectSetUserMatherr];
    g_exMsvcrtUserMatherr = matherr;
    if (original != NULL)
        original(matherr);
}

/*===========================================================================
  __libm_error_support -- Windows XP's (77C54A65), for the SSE2 routines.

  ExMsvcrtLibmErrorSupport(argument1, argument2, result, code): the routine
  passes the addresses of its arguments and of its proposed result, and a
  code naming the case. XP's table of codes, with what each does:

    code   _exception type   name    errno when _matherr declines
    2      _SING             log     ERANGE
    3      _DOMAIN           log     EDOM
    8      _SING             log10   ERANGE
    9      _DOMAIN           log10   EDOM
    14     _OVERFLOW         exp     ERANGE
    15     _UNDERFLOW        exp     -- (_matherr's answer is not asked)
    24     _OVERFLOW         pow     ERANGE
    25     _UNDERFLOW        pow     --
    26     -- the result becomes 1.0, nothing else happens
    27     _SING             pow     ERANGE
    28     _DOMAIN           pow     EDOM
    29     _DOMAIN           pow     EDOM    (result = argument1 first)
    161    _OVERFLOW         exp2    ERANGE
    162    _UNDERFLOW        exp2    ERANGE
    166    _OVERFLOW         exp10   ERANGE
    170    _SING             log2    ERANGE
    171    _DOMAIN           log2    EDOM
    1000   _DOMAIN           log     EDOM    (result = argument1 first: a NaN)
    1001   _DOMAIN           log10   EDOM    (the same)
    1002   _DOMAIN           exp     EDOM    (the same)
    1003   _DOMAIN           atan    EDOM    (the same)
    1004   _DOMAIN           ceil    EDOM    (the same)
    1005   _DOMAIN           floor   EDOM    (the same)
    1006   _DOMAIN           pow     EDOM
    1007   _DOMAIN           modf    EDOM    (result = argument1 first)
    other  nothing happens

  The doubles travel through the x87 unit (FLD / FSTP), as in XP's code, so
  a signalling NaN is stored quiet and the x87 status records it.
===========================================================================*/
#define EX_MSVCRT_DOMAIN    1
#define EX_MSVCRT_SING      2
#define EX_MSVCRT_OVERFLOW  3
#define EX_MSVCRT_UNDERFLOW 4

typedef struct _EX_MSVCRT_LIBM_ERROR {
    int         Code;
    int         Type;               /* the _exception type                         */
    const char *FunctionName;
    int         Errno;              /* 0: errno is left alone                       */
    BOOL        ResultIsArgument;   /* the proposed result becomes argument1 first  */
} EX_MSVCRT_LIBM_ERROR;

/* Code 26 is not in the table: it only makes the result 1.0. */
#define EX_MSVCRT_LIBM_RESULT_ONE 26

static const EX_MSVCRT_LIBM_ERROR kExMsvcrtLibmErrors[] = {
    {    2, EX_MSVCRT_SING,      "log",   EX_MSVCRT_ERANGE, FALSE },
    {    3, EX_MSVCRT_DOMAIN,    "log",   EX_MSVCRT_EDOM,   FALSE },
    {    8, EX_MSVCRT_SING,      "log10", EX_MSVCRT_ERANGE, FALSE },
    {    9, EX_MSVCRT_DOMAIN,    "log10", EX_MSVCRT_EDOM,   FALSE },
    {   14, EX_MSVCRT_OVERFLOW,  "exp",   EX_MSVCRT_ERANGE, FALSE },
    {   15, EX_MSVCRT_UNDERFLOW, "exp",   0,                FALSE },
    {   24, EX_MSVCRT_OVERFLOW,  "pow",   EX_MSVCRT_ERANGE, FALSE },
    {   25, EX_MSVCRT_UNDERFLOW, "pow",   0,                FALSE },
    {   27, EX_MSVCRT_SING,      "pow",   EX_MSVCRT_ERANGE, FALSE },
    {   28, EX_MSVCRT_DOMAIN,    "pow",   EX_MSVCRT_EDOM,   FALSE },
    {   29, EX_MSVCRT_DOMAIN,    "pow",   EX_MSVCRT_EDOM,   TRUE  },
    {  161, EX_MSVCRT_OVERFLOW,  "exp2",  EX_MSVCRT_ERANGE, FALSE },
    {  162, EX_MSVCRT_UNDERFLOW, "exp2",  EX_MSVCRT_ERANGE, FALSE },
    {  166, EX_MSVCRT_OVERFLOW,  "exp10", EX_MSVCRT_ERANGE, FALSE },
    {  170, EX_MSVCRT_SING,      "log2",  EX_MSVCRT_ERANGE, FALSE },
    {  171, EX_MSVCRT_DOMAIN,    "log2",  EX_MSVCRT_EDOM,   FALSE },
    { 1000, EX_MSVCRT_DOMAIN,    "log",   EX_MSVCRT_EDOM,   TRUE  },
    { 1001, EX_MSVCRT_DOMAIN,    "log10", EX_MSVCRT_EDOM,   TRUE  },
    { 1002, EX_MSVCRT_DOMAIN,    "exp",   EX_MSVCRT_EDOM,   TRUE  },
    { 1003, EX_MSVCRT_DOMAIN,    "atan",  EX_MSVCRT_EDOM,   TRUE  },
    { 1004, EX_MSVCRT_DOMAIN,    "ceil",  EX_MSVCRT_EDOM,   TRUE  },
    { 1005, EX_MSVCRT_DOMAIN,    "floor", EX_MSVCRT_EDOM,   TRUE  },
    { 1006, EX_MSVCRT_DOMAIN,    "pow",   EX_MSVCRT_EDOM,   FALSE },
    { 1007, EX_MSVCRT_DOMAIN,    "modf",  EX_MSVCRT_EDOM,   TRUE  },
};

/* *destination = *source through the x87 unit (FLD m64, FSTP m64). */
static void ExMsvcrtpCopyThroughX87(double *destination, const double *source)
{
    __asm__ volatile ("fldl (%1)\n\tfstpl (%0)" : : "r"(destination), "r"(source) : "memory", "st");
}

void __cdecl ExMsvcrtLibmErrorSupport(const double *argument1, const double *argument2, double *result,
                                      int errorCode)
{
    const EX_MSVCRT_LIBM_ERROR *error = NULL;
    EX_MSVCRT_EXCEPTION exception;
    ULONG index;
    int handled;

    if (errorCode == EX_MSVCRT_LIBM_RESULT_ONE) {
        __asm__ volatile ("fld1\n\tfstpl (%0)" : : "r"(result) : "memory", "st");
        return;
    }
    for (index = 0; index < sizeof(kExMsvcrtLibmErrors) / sizeof(kExMsvcrtLibmErrors[0]); index++) {
        if (kExMsvcrtLibmErrors[index].Code == errorCode) {
            error = &kExMsvcrtLibmErrors[index];
            break;
        }
    }
    if (error == NULL)
        return;                                     /* a code XP does not know */

    exception.type = error->Type;
    exception.name = (char *)error->FunctionName;
    if (error->ResultIsArgument)
        ExMsvcrtpCopyThroughX87(result, argument1);
    ExMsvcrtpCopyThroughX87(&exception.arg1, argument1);
    ExMsvcrtpCopyThroughX87(&exception.arg2, argument2);
    ExMsvcrtpCopyThroughX87(&exception.retval, result);

    handled = g_exMsvcrtUserMatherr != NULL ? g_exMsvcrtUserMatherr(&exception) : 0;
    if (!handled && error->Errno != 0)
        *_errno() = error->Errno;
    ExMsvcrtpCopyThroughX87(result, &exception.retval);
}

/*===========================================================================
  Process attach: detect SSE2 and find Windows 2000's own routines.
===========================================================================*/

/* Whether an address lies in this module (ExMsvcrt.dll). */
static BOOL ExMsvcrtpIsOwnAddress(const void *address)
{
    EX_MSVCRT_MEMORY_REGION addressRegion, moduleRegion;
    if (VirtualQuery(address, &addressRegion, sizeof(addressRegion)) == 0) return FALSE;
    if (VirtualQuery(&g_exMsvcrtSse2Available, &moduleRegion, sizeof(moduleRegion)) == 0) return FALSE;
    return addressRegion.AllocationBase == moduleRegion.AllocationBase;
}

/* Windows 2000's routine behind redirect `index`: at its alias ordinal in the
   augmented msvcrt.dll, or -- in a C runtime that does not forward the name
   here (a program that loads ExMsvcrt.dll itself) -- the export itself. NULL
   only when the name is forwarded here but the alias is missing, which a
   consistent installation never has. */
static void *ExMsvcrtpFindOriginal(HMODULE runtime, ULONG index)
{
    void *routine = (void *)GetProcAddress(runtime, (LPCSTR)(ULONG_PTR)(EX_MSVCRT_FIRST_ALIAS_ORDINAL + index));
    if (routine != NULL)
        return routine;
    routine = (void *)GetProcAddress(runtime, kExMsvcrtRedirectNames[index]);
    if (routine != NULL && !ExMsvcrtpIsOwnAddress(routine))
        return routine;
    return NULL;
}

/*
 * Called from DllEntry on process attach. ExMsvcrt is loaded into nearly
 * every process -- almost every program's start-up code registers its
 * _matherr through __setusermatherr, winlogon.exe and services.exe included
 * -- so this never refuses the load: it only records what it finds. (A
 * routine that could not be found stays NULL; only a damaged installation
 * has one, and only a call to that one math routine would then fail.)
 */
void ExMsvcrtSse2MathProcessAttach(void)
{
    HMODULE runtime = GetModuleHandleA("msvcrt.dll");   /* loaded: ExMsvcrt imports it */
    ULONG index;

    g_exMsvcrtSse2Available = 0;
    if ((ExMsvcrtpProcessorFeatureBits() & EX_MSVCRT_CPUID_EDX_SSE2) != 0 && ExMsvcrtpSse2InstructionRuns())
        g_exMsvcrtSse2Available = 1;
    g_exMsvcrtUseSse2MathRoutines = 0;

    for (index = 0; index < ExMsvcrtRedirectCount; index++)
        g_exMsvcrtOriginalMathRoutine[index] = runtime != NULL ? ExMsvcrtpFindOriginal(runtime, index) : NULL;
}
