/*===========================================================================
  sse2mathtest.c -- SSE2MATH.EXE: on-target test of Windows XP's SSE2 math
                    routines in msvcrt.dll: _set_SSE2_enable, and ceil,
                    floor, modf, atan, exp, log, log10, pow and _CIpow /
                    _CIexp answering with XP's SSE2 code once it is on.

  On Windows XP SP3 the routines are msvcrt's own; on Windows 2000 +
  ExWrapper the augmented msvcrt.dll forwards _set_SSE2_enable and the math
  exports to ExMsvcrt (modules/exmsvcrt/exmsvcrt_sse2math.c / .S), which runs
  Windows XP's SSE2 routines or Windows 2000's own x87 ones exactly as XP's
  dispatchers choose. The same verdicts print on both systems:

    enable-*      _set_SSE2_enable(1) answers 1 on a processor with SSE2
                  (CPUID; the program reports INFO and checks 0 without it),
                  _set_SSE2_enable(0) answers 0;
    value-N       with the SSE2 routines on: the result of each function for
                  a hundred arguments -- rounding edges, subnormals, the
                  ranges each routine reduces differently (atan's tables, exp
                  near overflow and underflow, log near 1), negative bases
                  with integral exponents -- bit for bit Windows XP's (the
                  expected values are Windows XP SP3's msvcrt.dll run in the
                  CPU emulator over the same arguments); modf's integer part
                  too;
    ci-*          _CIpow and _CIexp (arguments on the x87 stack), the same;
    error-N       the special cases: the result, errno, and the struct
                  _exception the program's _matherr receives (registered
                  through __setusermatherr, as a program that defines
                  _matherr does): type, function name, arguments, proposed
                  result -- XP's, through __libm_error_support;
    claim-*       a _matherr that claims the case leaves errno alone and its
                  changed result is what the function returns;
    unmasked-*    with an SSE exception unmasked the x87 routine answers
                  (the result of the x87 routine with the SSE2 routines off).

  Results go to the console and to COM1, one "SSE2MATH: PASS|FAIL <check>"
  line each, "SSE2MATH: INFO" lines, then "SSE2MATH: RESULT pass=<n>
  fail=<m>"; the exit code is the number of failures. Nothing here depends
  on the system's language.
===========================================================================*/
#include "excore.h"

/*---------------------------------------------------------------------------
  kernel32: the harness's own needs.
---------------------------------------------------------------------------*/
__declspec(dllimport) HANDLE WINAPI CreateFileW(LPCWSTR, DWORD, DWORD, PVOID, DWORD, DWORD, HANDLE);
__declspec(dllimport) BOOL   WINAPI WriteFile(HANDLE, LPCVOID, DWORD, PDWORD, PVOID);
__declspec(dllimport) BOOL   WINAPI CloseHandle(HANDLE);
__declspec(dllimport) HANDLE WINAPI GetStdHandle(DWORD);
__declspec(dllimport) VOID   WINAPI Sleep(DWORD);
__declspec(dllimport) VOID   WINAPI ExitProcess(UINT);

/*---------------------------------------------------------------------------
  The functions under test, imported by name from msvcrt.dll as a program
  built for Windows XP imports them.
---------------------------------------------------------------------------*/
typedef struct _MATH_EXCEPTION {                /* struct _exception (math.h) */
    int     type;
    char   *name;
    double  arg1;
    double  arg2;
    double  retval;
} MATH_EXCEPTION;
typedef int (__cdecl *MATHERR_ROUTINE)(MATH_EXCEPTION *exception);

__declspec(dllimport) int    __cdecl _set_SSE2_enable(int flag);
__declspec(dllimport) void   __cdecl __setusermatherr(MATHERR_ROUTINE matherr);
__declspec(dllimport) int *  __cdecl _errno(void);
__declspec(dllimport) double __cdecl ceil(double);
__declspec(dllimport) double __cdecl floor(double);
__declspec(dllimport) double __cdecl modf(double, double *);
__declspec(dllimport) double __cdecl atan(double);
__declspec(dllimport) double __cdecl exp(double);
__declspec(dllimport) double __cdecl log(double);
__declspec(dllimport) double __cdecl log10(double);
__declspec(dllimport) double __cdecl pow(double, double);
__declspec(dllimport) void   __cdecl _CIpow(void);     /* x87 stack: base in st(1), exponent in st(0) */
__declspec(dllimport) void   __cdecl _CIexp(void);     /* x87 stack: the argument in st(0)            */

/* The MSVC floating-point marker a freestanding program defines itself. */
int _fltused = 0x9875;

#define STD_OUTPUT_HANDLE_     ((DWORD)-11)
#define GENERIC_WRITE_         0x40000000UL
#define OPEN_EXISTING_         3
#define INVALID_HANDLE_VALUE_  ((HANDLE)(LONG_PTR)-1)
#define EX_ANY_BITS            0x0123456789ABCDEFULL   /* a value the case does not compare */
#define ERRNO_UNTOUCHED        0x5A5A

/*---------------------------------------------------------------------------
  Output: console + COM1, hand-formatted (as xpmsvcrt3test.c).
---------------------------------------------------------------------------*/
#define SERIAL_LINE_CAPACITY   240
#define SERIAL_OPEN_ATTEMPTS   25
#define SERIAL_RETRY_DELAY_MS  4

static char  g_serialLine[SERIAL_LINE_CAPACITY];
static DWORD g_serialLineLength;
static int   g_passed, g_failed;

static void WriteSerialLine(void)
{
    static const WCHAR serialPort[] = { 'C','O','M','1', 0 };
    HANDLE port = INVALID_HANDLE_VALUE_;
    DWORD written;
    int attempt;
    for (attempt = 0; attempt < SERIAL_OPEN_ATTEMPTS; attempt++) {
        port = CreateFileW(serialPort, GENERIC_WRITE_, 0, NULL, OPEN_EXISTING_, 0, NULL);
        if (port != INVALID_HANDLE_VALUE_) break;
        Sleep(SERIAL_RETRY_DELAY_MS);
    }
    if (port != INVALID_HANDLE_VALUE_) {
        WriteFile(port, g_serialLine, g_serialLineLength, &written, NULL);
        CloseHandle(port);
    }
    g_serialLineLength = 0;
}

static void Emit(const char *text)
{
    DWORD length = 0, written, i;
    while (text[length] != 0) length++;
    WriteFile(GetStdHandle(STD_OUTPUT_HANDLE_), text, length, &written, NULL);
    for (i = 0; i < length; i++) {
        g_serialLine[g_serialLineLength++] = text[i];
        if (text[i] == '\n' || g_serialLineLength == SERIAL_LINE_CAPACITY) WriteSerialLine();
    }
}

static void EmitUnsigned(DWORD value)
{
    char text[11];
    int position = 10;
    text[position] = 0;
    do { text[--position] = (char)('0' + value % 10); value /= 10; } while (value != 0);
    Emit(text + position);
}

static void EmitBits(unsigned long long value)
{
    static const char digits[] = "0123456789ABCDEF";
    char text[19];
    int index;
    text[0] = '0'; text[1] = 'x'; text[18] = 0;
    for (index = 17; index >= 2; index--) { text[index] = digits[value & 15u]; value >>= 4; }
    Emit(text);
}

static void Verdict(BOOL passed, const char *check, DWORD number, const char *detail, unsigned long long got,
                    unsigned long long expected)
{
    if (passed) g_passed++; else g_failed++;
    Emit(passed ? "SSE2MATH: PASS " : "SSE2MATH: FAIL ");
    Emit(check);
    if (number != (DWORD)-1) { Emit("-"); EmitUnsigned(number); }
    if (detail != NULL) { Emit(" "); Emit(detail); }
    Emit(" got="); EmitBits(got);
    if (!passed) { Emit(" expected="); EmitBits(expected); }
    Emit("\n");
}

static void Info(const char *what, DWORD value)
{
    Emit("SSE2MATH: INFO "); Emit(what); Emit("="); EmitUnsigned(value); Emit("\n");
}

/*---------------------------------------------------------------------------
  Bits of doubles, and the x87-stack forms.
---------------------------------------------------------------------------*/
typedef union _DOUBLE_BITS { double value; unsigned long long bits; } DOUBLE_BITS;

static double FromBits(unsigned long long bits) { DOUBLE_BITS u; u.bits = bits; return u.value; }
static unsigned long long ToBits(double value) { DOUBLE_BITS u; u.value = value; return u.bits; }

static unsigned long long CallCIpow(unsigned long long base, unsigned long long exponent)
{
    unsigned long long result;
    __asm__ volatile ("fldl %1\n\t"
                      "fldl %2\n\t"
                      "call *%3\n\t"
                      "fstpl %0"
                      : "=m"(result) : "m"(base), "m"(exponent), "r"(_CIpow)
                      : "eax", "ecx", "edx", "memory", "st", "st(1)", "st(2)", "st(3)", "st(4)", "st(5)",
                        "st(6)", "st(7)", "xmm0", "xmm1", "xmm2", "xmm3", "xmm4", "xmm5", "xmm6", "xmm7");
    return result;
}

static unsigned long long CallCIexp(unsigned long long argument)
{
    unsigned long long result;
    __asm__ volatile ("fldl %1\n\t"
                      "call *%2\n\t"
                      "fstpl %0"
                      : "=m"(result) : "m"(argument), "r"(_CIexp)
                      : "eax", "ecx", "edx", "memory", "st", "st(1)", "st(2)", "st(3)", "st(4)", "st(5)",
                        "st(6)", "st(7)", "xmm0", "xmm1", "xmm2", "xmm3", "xmm4", "xmm5", "xmm6", "xmm7");
    return result;
}

static DWORD ReadMxcsr(void) { DWORD value; __asm__ volatile ("stmxcsr %0" : "=m"(value)); return value; }
static DWORD ReadX87ControlWord(void) { WORD value; __asm__ volatile ("fnstcw %0" : "=m"(value)); return value; }
static void  WriteX87ControlWord(WORD value) { __asm__ volatile ("fldcw %0" : : "m"(value)); }

/* The control word a Windows thread starts with, as a processor reports it:
   53-bit precision, round to nearest, every exception masked -- and bit 6,
   which a real x87 unit always reads back as 1. The dispatchers take the SSE2
   routines only when the low seven bits are all set. QEMU's emulated x87 unit
   returns bit 6 as the system stored it (clear: 0x023F), so under QEMU
   Windows XP's own msvcrt -- and ExMsvcrt alike -- would run the x87 routines;
   the test loads the value a real processor reports before it starts. */
#define WINDOWS_X87_CONTROL_WORD 0x027F
static void  WriteMxcsr(DWORD value) { __asm__ volatile ("ldmxcsr %0" : : "m"(value)); }

static BOOL ProcessorHasSse2(void)
{
    DWORD flagsBefore, flagsAfter, features = 0;
    __asm__ volatile ("pushfl\n\tpopl %0\n\tmovl %0, %%eax\n\txorl $0x200000, %%eax\n\tpushl %%eax\n\tpopfl\n\t"
                      "pushfl\n\tpopl %1\n\tpushl %0\n\tpopfl"
                      : "=&r"(flagsBefore), "=&r"(flagsAfter) : : "eax", "cc");
    if (((flagsBefore ^ flagsAfter) & 0x200000) == 0) return FALSE;
    __asm__ volatile ("cpuid" : "=d"(features) : "a"(1) : "ebx", "ecx");
    return (features & 0x04000000) != 0;
}

/*---------------------------------------------------------------------------
  Windows XP SP3 msvcrt.dll's answers with its SSE2 routines on, generated
  in the CPU emulator (test/host/exmsvcrt_sse2math_hosttest.py's harness)
  over these arguments. For modf, `second` is the integer part.
---------------------------------------------------------------------------*/
typedef struct _VALUE_CASE {
    const char        *function;
    unsigned long long argument;
    unsigned long long second;      /* pow's exponent, modf's integer part */
    unsigned long long result;
} VALUE_CASE;

static const VALUE_CASE g_valueCases[] = {
    { "ceil", 0x4004000000000000ULL, 0, 0x4008000000000000ULL },   /* ceil(2.5) */
    { "ceil", 0xC004000000000000ULL, 0, 0xC000000000000000ULL },   /* ceil(-2.5) */
    { "ceil", 0x3FD0000000000000ULL, 0, 0x3FF0000000000000ULL },   /* ceil(0.25) */
    { "ceil", 0xBFD0000000000000ULL, 0, 0x8000000000000000ULL },   /* ceil(-0.25) */
    { "ceil", 0x000012688B70E62BULL, 0, 0x3FF0000000000000ULL },   /* ceil(1e-310) */
    { "ceil", 0x800012688B70E62BULL, 0, 0x8000000000000000ULL },   /* ceil(-1e-310) */
    { "ceil", 0x432FFFFFFFFFFFFFULL, 0, 0x4330000000000000ULL },   /* ceil(4503599627370495.5) */
    { "ceil", 0xC32FFFFFFFFFFFFFULL, 0, 0xC32FFFFFFFFFFFFEULL },   /* ceil(-4503599627370495.5) */
    { "ceil", 0x7E37E43C8800759CULL, 0, 0x7E37E43C8800759CULL },   /* ceil(1e+300) */
    { "ceil", 0x0000000000000000ULL, 0, 0x0000000000000000ULL },   /* ceil(0.0) */
    { "ceil", 0x8000000000000000ULL, 0, 0x8000000000000000ULL },   /* ceil(-0.0) */
    { "floor", 0x4004000000000000ULL, 0, 0x4000000000000000ULL },   /* floor(2.5) */
    { "floor", 0xC004000000000000ULL, 0, 0xC008000000000000ULL },   /* floor(-2.5) */
    { "floor", 0x3FD0000000000000ULL, 0, 0x0000000000000000ULL },   /* floor(0.25) */
    { "floor", 0xBFD0000000000000ULL, 0, 0xBFF0000000000000ULL },   /* floor(-0.25) */
    { "floor", 0x000012688B70E62BULL, 0, 0x0000000000000000ULL },   /* floor(1e-310) */
    { "floor", 0x800012688B70E62BULL, 0, 0xBFF0000000000000ULL },   /* floor(-1e-310) */
    { "floor", 0x432FFFFFFFFFFFFFULL, 0, 0x432FFFFFFFFFFFFEULL },   /* floor(4503599627370495.5) */
    { "floor", 0xC32FFFFFFFFFFFFFULL, 0, 0xC330000000000000ULL },   /* floor(-4503599627370495.5) */
    { "floor", 0xFE37E43C8800759CULL, 0, 0xFE37E43C8800759CULL },   /* floor(-1e+300) */
    { "floor", 0x0000000000000000ULL, 0, 0x0000000000000000ULL },   /* floor(0.0) */
    { "floor", 0x8000000000000000ULL, 0, 0x8000000000000000ULL },   /* floor(-0.0) */
    { "atan", 0x3FE0000000000000ULL, 0, 0x3FDDAC670561BB4FULL },   /* atan(0.5) */
    { "atan", 0xBFE0000000000000ULL, 0, 0xBFDDAC670561BB4FULL },   /* atan(-0.5) */
    { "atan", 0x3E112E0BE826D695ULL, 0, 0x3E112E0BE826D695ULL },   /* atan(1e-09) */
    { "atan", 0x3BC79CA10C924223ULL, 0, 0x3BC79CA10C924223ULL },   /* atan(1e-20) */
    { "atan", 0x3F9EB851EB851EB8ULL, 0, 0x3F9EB5F644234B83ULL },   /* atan(0.03) */
    { "atan", 0x3FD3333333333333ULL, 0, 0x3FD2A73A661EAF06ULL },   /* atan(0.3) */
    { "atan", 0x3FE6666666666666ULL, 0, 0x3FE38B112D7BD4ADULL },   /* atan(0.7) */
    { "atan", 0x3FF0000000000000ULL, 0, 0x3FE921FB54442D18ULL },   /* atan(1.0) */
    { "atan", 0x4000000000000000ULL, 0, 0x3FF1B6E192EBBE44ULL },   /* atan(2.0) */
    { "atan", 0x401F99999999999AULL, 0, 0x3FF71E3E5F2C979FULL },   /* atan(7.9) */
    { "atan", 0x4021000000000000ULL, 0, 0x3FF7424DE90454D4ULL },   /* atan(8.5) */
    { "atan", 0x4059000000000000ULL, 0, 0x3FF8F905EB2DEF22ULL },   /* atan(100.0) */
    { "atan", 0xC202A05F20000000ULL, 0, 0xBFF921FB543D4DE0ULL },   /* atan(-10000000000.0) */
    { "atan", 0x434E32B478974000ULL, 0, 0x3FF921FB54442D18ULL },   /* atan(1.7e+16) */
    { "atan", 0x000012688B70E62BULL, 0, 0x000012688B70E62BULL },   /* atan(1e-310) */
    { "exp", 0x3FE0000000000000ULL, 0, 0x3FFA61298E1E069CULL },   /* exp(0.5) */
    { "exp", 0xBFE0000000000000ULL, 0, 0x3FE368B2FC6F960AULL },   /* exp(-0.5) */
    { "exp", 0x3FF0000000000000ULL, 0, 0x4005BF0A8B145769ULL },   /* exp(1.0) */
    { "exp", 0x3DDB7CDFD9D7BDBBULL, 0, 0x3FF000000006DF38ULL },   /* exp(1e-10) */
    { "exp", 0x4000000000000000ULL, 0, 0x401D8E64B8D4DDAEULL },   /* exp(2.0) */
    { "exp", 0x4024000000000000ULL, 0, 0x40D5829DCF950560ULL },   /* exp(10.0) */
    { "exp", 0xC024000000000000ULL, 0, 0x3F07CD79B5647C9BULL },   /* exp(-10.0) */
    { "exp", 0x4059000000000000ULL, 0, 0x48F3494A9B171BF5ULL },   /* exp(100.0) */
    { "exp", 0x4085E00000000000ULL, 0, 0x7F0D945DF4F8EC8EULL },   /* exp(700.0) */
    { "exp", 0x40862D999999999AULL, 0, 0x7FED75AE7A50EE14ULL },   /* exp(709.7) */
    { "exp", 0xC085E00000000000ULL, 0, 0x00D14F2B0FB9307FULL },   /* exp(-700.0) */
    { "exp", 0xC086240000000000ULL, 0, 0x000E6CF6D08897ACULL },   /* exp(-708.5) */
    { "exp", 0xC087200000000000ULL, 0, 0x0000000000000055ULL },   /* exp(-740.0) */
    { "exp", 0xC08748CCCCCCCCCDULL, 0, 0x0000000000000001ULL },   /* exp(-745.1) */
    { "exp", 0x0000000000000000ULL, 0, 0x3FF0000000000000ULL },   /* exp(0.0) */
    { "log", 0x3FE0000000000000ULL, 0, 0xBFE62E42FEFA39EFULL },   /* log(0.5) */
    { "log", 0x3FF8000000000000ULL, 0, 0x3FD9F323ECBF984CULL },   /* log(1.5) */
    { "log", 0x4000000000000000ULL, 0, 0x3FE62E42FEFA39EFULL },   /* log(2.0) */
    { "log", 0x3FF000001AD7F29BULL, 0, 0x3E7AD7F2847B6492ULL },   /* log(1.0000001) */
    { "log", 0x3FEFFFFFCA501ACBULL, 0, 0xBE7AD7F2B1049B9FULL },   /* log(0.9999999) */
    { "log", 0x4024000000000000ULL, 0, 0x40026BB1BBB55516ULL },   /* log(10.0) */
    { "log", 0x54B249AD2594C37DULL, 0, 0x406CC845B54B54F2ULL },   /* log(1e+100) */
    { "log", 0x2B2BFF2EE48E0530ULL, 0, 0xC06CC845B54B54F2ULL },   /* log(1e-100) */
    { "log", 0x000012688B70E62BULL, 0, 0xC0864E69394D9508ULL },   /* log(1e-310) */
    { "log", 0x4008000000000000ULL, 0, 0x3FF193EA7AAD030BULL },   /* log(3.0) */
    { "log", 0x401C000000000000ULL, 0, 0x3FFF2272AE325A57ULL },   /* log(7.0) */
    { "log", 0x40FE240C9FBE76C9ULL, 0, 0x40277281CAD8A844ULL },   /* log(123456.789) */
    { "log10", 0x3FE0000000000000ULL, 0, 0xBFD34413509F79FFULL },   /* log10(0.5) */
    { "log10", 0x3FF8000000000000ULL, 0, 0x3FC68A288B60B7FCULL },   /* log10(1.5) */
    { "log10", 0x4000000000000000ULL, 0, 0x3FD34413509F79FFULL },   /* log10(2.0) */
    { "log10", 0x3FF000001AD7F29BULL, 0, 0x3E6750E5CA0B1098ULL },   /* log10(1.0000001) */
    { "log10", 0x3FEFFFFFCA501ACBULL, 0, 0xBE6750E5F0BA08CDULL },   /* log10(0.9999999) */
    { "log10", 0x4024000000000000ULL, 0, 0x3FF0000000000000ULL },   /* log10(10.0) */
    { "log10", 0x54B249AD2594C37DULL, 0, 0x4059000000000000ULL },   /* log10(1e+100) */
    { "log10", 0x2B2BFF2EE48E0530ULL, 0, 0xC059000000000000ULL },   /* log10(1e-100) */
    { "log10", 0x000012688B70E62BULL, 0, 0xC073600000000000ULL },   /* log10(1e-310) */
    { "log10", 0x4008000000000000ULL, 0, 0x3FDE8927964FD5FDULL },   /* log10(3.0) */
    { "log10", 0x401C000000000000ULL, 0, 0x3FEB0B0B0B78CC3FULL },   /* log10(7.0) */
    { "log10", 0x40FE240C9FBE76C9ULL, 0, 0x40145DB61A282512ULL },   /* log10(123456.789) */
    { "pow", 0x4000000000000000ULL, 0x3FE0000000000000ULL, 0x3FF6A09E667F3BCDULL },   /* pow(2.0, 0.5) */
    { "pow", 0x4000000000000000ULL, 0x4024000000000000ULL, 0x4090000000000000ULL },   /* pow(2.0, 10.0) */
    { "pow", 0x4000000000000000ULL, 0xC024000000000000ULL, 0x3F50000000000000ULL },   /* pow(2.0, -10.0) */
    { "pow", 0x4024000000000000ULL, 0x3FD3333333333333ULL, 0x3FFFEC982D5BB8AFULL },   /* pow(10.0, 0.3) */
    { "pow", 0x3FE0000000000000ULL, 0x400A666666666666ULL, 0x3FB9FDF8BCCE533EULL },   /* pow(0.5, 3.3) */
    { "pow", 0x3FF8000000000000ULL, 0x4059000000000000ULL, 0x43969194F299CDDAULL },   /* pow(1.5, 100.0) */
    { "pow", 0x4008000000000000ULL, 0xC004000000000000ULL, 0x3FB06C22E8802D6EULL },   /* pow(3.0, -2.5) */
    { "pow", 0xC000000000000000ULL, 0x4008000000000000ULL, 0xC020000000000000ULL },   /* pow(-2.0, 3.0) */
    { "pow", 0xC000000000000000ULL, 0x4010000000000000ULL, 0x4030000000000000ULL },   /* pow(-2.0, 4.0) */
    { "pow", 0xC020000000000000ULL, 0xC008000000000000ULL, 0xBF60000000000000ULL },   /* pow(-8.0, -3.0) */
    { "pow", 0x4202A05F20000000ULL, 0x3FB999999999999AULL, 0x4024000000000001ULL },   /* pow(10000000000.0, 0.1) */
    { "pow", 0x401C000000000000ULL, 0x3FD5555555555555ULL, 0x3FFE9B5DBA58189DULL },   /* pow(7.0, 0.3333333333333333) */
    { "pow", 0x3FEFF7CED916872BULL, 0x408F400000000000ULL, 0x3FD788526411ED72ULL },   /* pow(0.999, 1000.0) */
    { "pow", 0x3FF004189374BC6AULL, 0xC08F400000000000ULL, 0x3FD78E5963B1CD81ULL },   /* pow(1.001, -1000.0) */
    { "pow", 0x4000000000000000ULL, 0x408FFC0000000000ULL, 0x7FE6A09E667F3BCDULL },   /* pow(2.0, 1023.5) */
    { "pow", 0x4000000000000000ULL, 0xC090C8CCCCCCCCCDULL, 0x0000000000000001ULL },   /* pow(2.0, -1074.2) */
    { "pow", 0x01A56E1FC2F8F359ULL, 0x3FE0000000000000ULL, 0x20CA2FE76A3F9475ULL },   /* pow(1e-300, 0.5) */
    { "pow", 0x405EDD2F1A9FBE77ULL, 0x401F8F5C28F5C28FULL, 0x435C37E53D5E93D2ULL },   /* pow(123.456, 7.89) */
    { "modf", 0x4006000000000000ULL, 0x4000000000000000ULL, 0x3FE8000000000000ULL },   /* modf(2.75): integer part, fraction */
    { "modf", 0xC006000000000000ULL, 0xC000000000000000ULL, 0xBFE8000000000000ULL },   /* modf(-2.75): integer part, fraction */
    { "modf", 0x000012688B70E62BULL, 0x0000000000000000ULL, 0x000012688B70E62BULL },   /* modf(1e-310): integer part, fraction */
    { "modf", 0xBFE0000000000000ULL, 0x8000000000000000ULL, 0xBFE0000000000000ULL },   /* modf(-0.5): integer part, fraction */
    { "modf", 0x432FFFFFFFFFFFFFULL, 0x432FFFFFFFFFFFFEULL, 0x3FE0000000000000ULL },   /* modf(4503599627370495.5): integer part, fraction */
    { "modf", 0x7E37E43C8800759CULL, 0x7E37E43C8800759CULL, 0x0000000000000000ULL },   /* modf(1e+300): integer part, fraction */
};

/* The special cases: function, arguments, result, errno (0: untouched), and
   the struct _exception _matherr receives (type 0: not called). modf's
   exception arg2 is the stack beyond its argument in Windows XP's code: not
   compared. */
typedef struct _ERROR_CASE {
    const char        *function;
    unsigned long long argument1;
    unsigned long long argument2;
    unsigned long long result;
    int                errnoValue;
    int                type;
    const char        *name;
    unsigned long long exceptionArg1;
    unsigned long long exceptionArg2;
    unsigned long long exceptionRetval;
} ERROR_CASE;

static const ERROR_CASE g_errorCases[] = {
    { "ceil", 0x7FF8000000000000ULL, 0x0000000000000000ULL, 0x7FF8000000000000ULL, 33, 1, "ceil", 0x7FF8000000000000ULL, 0x7FF8000000000000ULL, 0x7FF8000000000000ULL },
    { "floor", 0xFFF8000000000000ULL, 0x0000000000000000ULL, 0xFFF8000000000000ULL, 33, 1, "floor", 0xFFF8000000000000ULL, 0xFFF8000000000000ULL, 0xFFF8000000000000ULL },
    { "atan", 0x7FF8000000000000ULL, 0x0000000000000000ULL, 0x7FF8000000000000ULL, 33, 1, "atan", 0x7FF8000000000000ULL, 0x7FF8000000000000ULL, 0x7FF8000000000000ULL },
    { "log", 0xBFF0000000000000ULL, 0x0000000000000000ULL, 0xFFF8000000000000ULL, 33, 1, "log", 0xBFF0000000000000ULL, 0xBFF0000000000000ULL, 0xFFF8000000000000ULL },
    { "log", 0x0000000000000000ULL, 0x0000000000000000ULL, 0xFFF0000000000000ULL, 34, 2, "log", 0x0000000000000000ULL, 0x0000000000000000ULL, 0xFFF0000000000000ULL },
    { "log10", 0xC000000000000000ULL, 0x0000000000000000ULL, 0xFFF8000000000000ULL, 33, 1, "log10", 0xC000000000000000ULL, 0xC000000000000000ULL, 0xFFF8000000000000ULL },
    { "log10", 0x0000000000000000ULL, 0x0000000000000000ULL, 0xFFF0000000000000ULL, 34, 2, "log10", 0x0000000000000000ULL, 0x0000000000000000ULL, 0xFFF0000000000000ULL },
    { "exp", 0x408F400000000000ULL, 0x0000000000000000ULL, 0x7FF0000000000000ULL, 34, 3, "exp", 0x408F400000000000ULL, 0x408F400000000000ULL, 0x7FF0000000000000ULL },
    { "exp", 0xC08F400000000000ULL, 0x0000000000000000ULL, 0x0000000000000000ULL, 0, 4, "exp", 0xC08F400000000000ULL, 0xC08F400000000000ULL, 0x0000000000000000ULL },
    { "exp", 0x7FF8000000000000ULL, 0x0000000000000000ULL, 0x7FF8000000000000ULL, 33, 1, "exp", 0x7FF8000000000000ULL, 0x7FF8000000000000ULL, 0x7FF8000000000000ULL },
    { "pow", 0x0000000000000000ULL, 0xBFF0000000000000ULL, 0x7FF0000000000000ULL, 34, 2, "pow", 0x0000000000000000ULL, 0xBFF0000000000000ULL, 0x7FF0000000000000ULL },
    { "pow", 0xC000000000000000ULL, 0x3FE0000000000000ULL, 0xFFF8000000000000ULL, 33, 1, "pow", 0xC000000000000000ULL, 0x3FE0000000000000ULL, 0xFFF8000000000000ULL },
    { "pow", 0x4024000000000000ULL, 0x4079000000000000ULL, 0x7FF0000000000000ULL, 34, 3, "pow", 0x4024000000000000ULL, 0x4079000000000000ULL, 0x7FF0000000000000ULL },
    { "pow", 0x4024000000000000ULL, 0xC079000000000000ULL, 0x0000000000000000ULL, 0, 4, "pow", 0x4024000000000000ULL, 0xC079000000000000ULL, 0x0000000000000000ULL },
    { "pow", 0x7FF8000000000000ULL, 0x4000000000000000ULL, 0x7FF8000000000000ULL, 33, 1, "pow", 0x7FF8000000000000ULL, 0x4000000000000000ULL, 0x7FF8000000000000ULL },
    { "modf", 0x7FF8000000000000ULL, 0x0000000000000000ULL, 0x7FF8000000000000ULL, 33, 1, "modf", 0x7FF8000000000000ULL, EX_ANY_BITS, 0x7FF8000000000000ULL },
};

/*---------------------------------------------------------------------------
  The program's _matherr.
---------------------------------------------------------------------------*/
static MATH_EXCEPTION g_lastException;
static int            g_matherrCalls;
static int            g_matherrAnswer;          /* 0: decline; 1: claim and change the result */

static int __cdecl TestMatherr(MATH_EXCEPTION *exception)
{
    g_lastException = *exception;
    g_matherrCalls++;
    if (g_matherrAnswer != 0) exception->retval = 42.0;
    return g_matherrAnswer;
}

static BOOL SameText(const char *first, const char *second)
{
    while (*first != 0 && *first == *second) { first++; second++; }
    return *first == *second;
}

static unsigned long long Evaluate(const char *function, unsigned long long argument1, unsigned long long argument2,
                                   unsigned long long *integerPart)
{
    double part = 0.0;
    double value = FromBits(argument1);
    double result;
    if (SameText(function, "ceil")) result = ceil(value);
    else if (SameText(function, "floor")) result = floor(value);
    else if (SameText(function, "atan")) result = atan(value);
    else if (SameText(function, "exp")) result = exp(value);
    else if (SameText(function, "log")) result = log(value);
    else if (SameText(function, "log10")) result = log10(value);
    else if (SameText(function, "pow")) result = pow(value, FromBits(argument2));
    else { result = modf(value, &part); if (integerPart != NULL) *integerPart = ToBits(part); }
    return ToBits(result);
}

/*---------------------------------------------------------------------------
  The checks.
---------------------------------------------------------------------------*/
static void CheckValues(void)
{
    DWORD index;
    for (index = 0; index < sizeof(g_valueCases) / sizeof(g_valueCases[0]); index++) {
        const VALUE_CASE *test = &g_valueCases[index];
        unsigned long long integerPart = 0;
        unsigned long long got = Evaluate(test->function, test->argument, test->second, &integerPart);
        BOOL modfCase = SameText(test->function, "modf");
        Verdict(got == test->result && (!modfCase || integerPart == test->second), "value", index, test->function,
                got, test->result);
    }
    /* _CIpow and _CIexp: the pow cases and the exp cases through the x87 stack. */
    for (index = 0; index < sizeof(g_valueCases) / sizeof(g_valueCases[0]); index++) {
        const VALUE_CASE *test = &g_valueCases[index];
        if (SameText(test->function, "pow")) {
            unsigned long long got = CallCIpow(test->argument, test->second);
            Verdict(got == test->result, "ci-pow", index, NULL, got, test->result);
        } else if (SameText(test->function, "exp")) {
            unsigned long long got = CallCIexp(test->argument);
            Verdict(got == test->result, "ci-exp", index, NULL, got, test->result);
        }
    }
}

static void CheckErrors(void)
{
    DWORD index;
    __setusermatherr(TestMatherr);
    g_matherrAnswer = 0;
    for (index = 0; index < sizeof(g_errorCases) / sizeof(g_errorCases[0]); index++) {
        const ERROR_CASE *test = &g_errorCases[index];
        unsigned long long got;
        BOOL exceptionMatches;
        g_matherrCalls = 0;
        *_errno() = ERRNO_UNTOUCHED;
        got = Evaluate(test->function, test->argument1, test->argument2, NULL);
        Verdict(got == test->result, "error-result", index, test->function, got, test->result);
        Verdict(*_errno() == (test->errnoValue != 0 ? test->errnoValue : ERRNO_UNTOUCHED), "error-errno", index,
                test->function, (unsigned long long)*_errno(),
                (unsigned long long)(test->errnoValue != 0 ? test->errnoValue : ERRNO_UNTOUCHED));
        if (test->type == 0) {
            Verdict(g_matherrCalls == 0, "error-no-matherr", index, test->function, g_matherrCalls, 0);
            continue;
        }
        exceptionMatches = g_matherrCalls == 1 && g_lastException.type == test->type &&
                           SameText(g_lastException.name, test->name) &&
                           ToBits(g_lastException.arg1) == test->exceptionArg1 &&
                           (test->exceptionArg2 == EX_ANY_BITS || ToBits(g_lastException.arg2) == test->exceptionArg2) &&
                           ToBits(g_lastException.retval) == test->exceptionRetval;
        Verdict(exceptionMatches, "error-matherr", index, test->name, (unsigned long long)g_lastException.type,
                (unsigned long long)test->type);
        if (!exceptionMatches) {
            Emit("SSE2MATH: INFO error-matherr-detail calls="); EmitUnsigned((DWORD)g_matherrCalls);
            Emit(" name="); Emit(g_matherrCalls != 0 && g_lastException.name != NULL ? g_lastException.name : "-");
            Emit(" arg1="); EmitBits(ToBits(g_lastException.arg1));
            Emit(" arg2="); EmitBits(ToBits(g_lastException.arg2));
            Emit(" retval="); EmitBits(ToBits(g_lastException.retval)); Emit("\n");
        }
    }

    /* A _matherr that claims the case: errno untouched, its result returned. */
    g_matherrAnswer = 1;
    *_errno() = ERRNO_UNTOUCHED;
    {
        unsigned long long got = ToBits(log(-1.0));
        Verdict(got == ToBits(42.0) && *_errno() == ERRNO_UNTOUCHED, "claim-log", (DWORD)-1, NULL, got, ToBits(42.0));
    }
    g_matherrAnswer = 0;
    __setusermatherr(NULL);
}

static void CheckUnmasked(void)
{
    /* With an SSE exception unmasked (here the inexact one, bit 12), the
       dispatcher takes the x87 routine: the same answer as with the SSE2
       routines off. */
    DWORD saved = ReadMxcsr();
    unsigned long long x87Result, unmaskedResult;
    _set_SSE2_enable(0);
    x87Result = ToBits(exp(0.5));
    _set_SSE2_enable(1);
    WriteMxcsr(saved & ~0x1000UL);
    unmaskedResult = ToBits(exp(0.5));
    WriteMxcsr(saved);
    Verdict(unmaskedResult == x87Result, "unmasked-exp", (DWORD)-1, NULL, unmaskedResult, x87Result);
}

void __stdcall start(void)
{
    BOOL sse2 = ProcessorHasSse2();
    int answer;
    Info("processor-sse2", (DWORD)sse2);
    Info("x87-control-word", ReadX87ControlWord());
    if (sse2) Info("mxcsr", ReadMxcsr());
    WriteX87ControlWord(WINDOWS_X87_CONTROL_WORD);
    answer = _set_SSE2_enable(0);
    Verdict(answer == 0, "enable-off", (DWORD)-1, NULL, (unsigned long long)answer, 0);
    answer = _set_SSE2_enable(1);
    Verdict(answer == (sse2 ? 1 : 0), "enable-on", (DWORD)-1, NULL, (unsigned long long)answer,
            (unsigned long long)(sse2 ? 1 : 0));
    if (answer == 1) {
        CheckValues();
        CheckErrors();
        CheckUnmasked();
    } else {
        Emit("SSE2MATH: INFO no SSE2 on this processor: the x87 routines answer, nothing more to compare\n");
    }
    _set_SSE2_enable(0);
    Emit("SSE2MATH: RESULT pass="); EmitUnsigned((DWORD)g_passed);
    Emit(" fail="); EmitUnsigned((DWORD)g_failed); Emit("\n");
    ExitProcess((UINT)g_failed);
}
