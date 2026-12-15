/*===========================================================================
  procfeaturetest.c -- PROCFEAT.EXE: on-target test of the processor features
                       Windows reports to every program
                       (IsProcessorFeaturePresent), on Windows 2000 + ExWrapper
                       (ExNtos.sys sets the one Windows 2000's kernel never
                       sets, modules/exntos/exntos.c) and on Windows XP SP3
                       (its kernel). Both must give Windows XP's answers.

  Windows XP SP3's KiInitializeKernel fills KUSER_SHARED_DATA's
  ProcessorFeatures[] from the processor's CPUID features as the kernel
  enabled them (and takes MMX, FXSR, SSE and SSE2 away again without a
  floating-point unit). The test works out the same answers from CPUID in
  user mode and compares:

    pf-2-cmpxchg8b   PF_COMPARE_EXCHANGE_DOUBLE        CPUID CX8
    pf-3-mmx         PF_MMX_INSTRUCTIONS_AVAILABLE     FPU and MMX
    pf-6-sse         PF_XMMI_INSTRUCTIONS_AVAILABLE    FPU, FXSR and SSE
    pf-7-3dnow       PF_3DNOW_INSTRUCTIONS_AVAILABLE   AMD's 3DNow! (an AMD
                                                       processor's extended
                                                       CPUID)
    pf-8-rdtsc       PF_RDTSC_INSTRUCTION_AVAILABLE    CPUID TSC
    pf-10-sse2       PF_XMMI64_INSTRUCTIONS_AVAILABLE  FPU, FXSR and SSE2 --
                                                       the entry Windows 2000's
                                                       kernel never sets

  and, when SSE2 is reported, that it can be used as Windows XP lets
  programs use it:

    sse2-runs        SSE2 instructions execute (a 64-bit PADDQ and a
                     PSHUFD give their results);
    sse2-state-kept  four threads at once each keep their own values in the
                     eight XMM registers across hundreds of thread switches
                     (Windows saves and restores them: FXSAVE / FXRSTOR).

  A processor without CPUID gets no features from XP's kernel (its
  KiGetCpuVendor answers 0); the test then says so and checks nothing. The
  3DNow! entry is checked on AMD processors, whose 3DNow! bit XP reads; on
  another vendor's it is only shown. One
  "PROCFEAT: PASS|FAIL <check> ..." line per check (console and COM1) and
  "PROCFEAT: RESULT pass=<n> fail=<m>" at the end (the exit code is the
  number of failures).
===========================================================================*/
#include "excore.h"

typedef DWORD (WINAPI *TEST_THREAD_ROUTINE)(PVOID parameter);

__declspec(dllimport) BOOL    WINAPI IsProcessorFeaturePresent(DWORD feature);
__declspec(dllimport) HANDLE  WINAPI CreateFileW(LPCWSTR, DWORD, DWORD, PVOID, DWORD, DWORD, HANDLE);
__declspec(dllimport) HANDLE  WINAPI CreateThread(PVOID, SIZE_T, TEST_THREAD_ROUTINE, PVOID, DWORD, PDWORD);
__declspec(dllimport) DWORD   WINAPI WaitForMultipleObjects(DWORD, const HANDLE *, BOOL, DWORD);
__declspec(dllimport) BOOL    WINAPI GetExitCodeThread(HANDLE, PDWORD);
__declspec(dllimport) BOOL    WINAPI WriteFile(HANDLE, LPCVOID, DWORD, PDWORD, PVOID);
__declspec(dllimport) BOOL    WINAPI CloseHandle(HANDLE);
__declspec(dllimport) HANDLE  WINAPI GetStdHandle(DWORD);
__declspec(dllimport) VOID    WINAPI ExitProcess(UINT);
__declspec(dllimport) VOID    WINAPI Sleep(DWORD);

/* The ProcessorFeatures[] entries checked. */
#define PF_COMPARE_EXCHANGE_DOUBLE_         2
#define PF_MMX_INSTRUCTIONS_AVAILABLE_      3
#define PF_XMMI_INSTRUCTIONS_AVAILABLE_     6
#define PF_3DNOW_INSTRUCTIONS_AVAILABLE_    7
#define PF_RDTSC_INSTRUCTION_AVAILABLE_     8
#define PF_XMMI64_INSTRUCTIONS_AVAILABLE_   10

/* CPUID leaf 1, EDX. */
#define CPUID_FPU                           0x00000001UL
#define CPUID_TSC                           0x00000010UL
#define CPUID_CX8                           0x00000100UL
#define CPUID_MMX                           0x00800000UL
#define CPUID_FXSR                          0x01000000UL
#define CPUID_SSE                           0x02000000UL
#define CPUID_SSE2                          0x04000000UL
/* CPUID leaf 0x80000001, EDX, on AMD processors. */
#define CPUID_EXTENDED_FEATURES_LEAF        0x80000001UL
#define CPUID_AMD_3DNOW                     0x80000000UL

#define STATE_THREADS                       4
#define STATE_ROUNDS                        60
#define SWITCHES_PER_ROUND                  4
#define STATE_TIMEOUT_MS                    60000
#define WAIT_FAILED_                        0xFFFFFFFFUL

/*---------------------------------------------------------------------------
  Output: console + COM1, hand-formatted (no C runtime). The serial port is
  opened per line and closed again, never held.
---------------------------------------------------------------------------*/
#define GENERIC_WRITE_         0x40000000UL
#define OPEN_EXISTING_         3UL
#define SERIAL_LINE_CAPACITY   240
#define SERIAL_OPEN_ATTEMPTS   25
#define SERIAL_RETRY_DELAY_MS  4

static char  g_serialLine[SERIAL_LINE_CAPACITY];
static DWORD g_serialLineLength;
static int   g_passed, g_failed;

static void WriteSerialLine(void)
{
    static const WCHAR serialPort[] = { 'C','O','M','1', 0 };
    HANDLE port = INVALID_HANDLE_VALUE;
    DWORD written;
    int attempt;
    for (attempt = 0; attempt < SERIAL_OPEN_ATTEMPTS; attempt++) {
        port = CreateFileW(serialPort, GENERIC_WRITE_, 0, NULL, OPEN_EXISTING_, 0, NULL);
        if (port != INVALID_HANDLE_VALUE) break;
        Sleep(SERIAL_RETRY_DELAY_MS);
    }
    if (port != INVALID_HANDLE_VALUE) {
        WriteFile(port, g_serialLine, g_serialLineLength, &written, NULL);
        CloseHandle(port);
    }
    g_serialLineLength = 0;
}

static void Emit(const char *text)
{
    DWORD length = 0, written, i;
    while (text[length] != 0) length++;
    WriteFile(GetStdHandle((DWORD)-11 /* STD_OUTPUT_HANDLE */), text, length, &written, NULL);
    for (i = 0; i < length; i++) {
        g_serialLine[g_serialLineLength++] = text[i];
        if (text[i] == '\n' || g_serialLineLength == SERIAL_LINE_CAPACITY) WriteSerialLine();
    }
}

static void EmitHex(DWORD value)
{
    static const char digits[] = "0123456789ABCDEF";
    char text[11];
    int i;
    text[0] = '0'; text[1] = 'x';
    for (i = 0; i < 8; i++) text[2 + i] = digits[(value >> (28 - 4 * i)) & 0xF];
    text[10] = 0;
    Emit(text);
}

static void EmitDecimal(DWORD value)
{
    char text[12];
    int i = 11;
    text[i] = 0;
    do { text[--i] = (char)('0' + value % 10); value /= 10; } while (value != 0);
    Emit(text + i);
}

static void Verdict(BOOL ok, const char *check)
{
    if (ok) g_passed++; else g_failed++;
    Emit(ok ? "PROCFEAT: PASS " : "PROCFEAT: FAIL ");
    Emit(check);
}

/*---------------------------------------------------------------------------
  CPUID, and Windows XP's answers worked out from it.
---------------------------------------------------------------------------*/
typedef struct {
    DWORD eax, ebx, ecx, edx;
} CPUID_RESULT;

static void Cpuid(DWORD leaf, CPUID_RESULT *result)
{
    DWORD eax = leaf, ebx, ecx = 0, edx;
    __asm__ __volatile__("cpuid" : "+a"(eax), "=b"(ebx), "+c"(ecx), "=d"(edx));
    result->eax = eax; result->ebx = ebx; result->ecx = ecx; result->edx = edx;
}

/* The vendor string (12 characters: EBX, EDX, ECX of leaf 0). */
static void CpuVendor(char vendor[13])
{
    CPUID_RESULT leaf0;
    int i;
    Cpuid(0, &leaf0);
    for (i = 0; i < 4; i++) {
        vendor[i]     = (char)(leaf0.ebx >> (8 * i));
        vendor[4 + i] = (char)(leaf0.edx >> (8 * i));
        vendor[8 + i] = (char)(leaf0.ecx >> (8 * i));
    }
    vendor[12] = 0;
}

static BOOL SameText(const char *a, const char *b)
{
    while (*a != 0 && *a == *b) { a++; b++; }
    return *a == *b;
}

/* Can the processor run CPUID? (EFLAGS.ID can be toggled.) A 486 without it
   gets no processor features from Windows XP's kernel. */
static BOOL HasCpuid(void)
{
    DWORD before, after;
    __asm__ __volatile__("pushfl\n\t"
                         "popl %0\n\t"
                         "movl %0, %1\n\t"
                         "xorl $0x00200000, %1\n\t"
                         "pushl %1\n\t"
                         "popfl\n\t"
                         "pushfl\n\t"
                         "popl %1\n\t"
                         "pushl %0\n\t"
                         "popfl"
                         : "=&r"(before), "=&r"(after));
    return ((before ^ after) & 0x00200000UL) != 0;
}

typedef struct {
    DWORD       feature;
    const char *check;
    BOOL        expected;
    BOOL        decided;                    /* FALSE: shown, not checked */
} FEATURE_CHECK;

/*---------------------------------------------------------------------------
  SSE2 at work. These functions alone are compiled for SSE2; the rest of the
  test keeps the i586 code every other ExWrapper binary has.
---------------------------------------------------------------------------*/
typedef struct {
    DWORD lanes[4];
} XMM_VALUE;

/* 64-bit lanes added (PADDQ: carry from the low into the high DWORD of each
   lane) and DWORDs shuffled (PSHUFD 0x1B: reversed). */
__attribute__((target("sse2")))
static BOOL Sse2Computes(void)
{
    XMM_VALUE first, second, sum, shuffled;
    first.lanes[0] = 0xFFFFFFFFUL; first.lanes[1] = 0x00000001UL;
    first.lanes[2] = 0x80000000UL; first.lanes[3] = 0x7FFFFFFFUL;
    second.lanes[0] = 0x00000001UL; second.lanes[1] = 0x00000002UL;
    second.lanes[2] = 0x80000000UL; second.lanes[3] = 0x00000000UL;
    __asm__ __volatile__("movdqu (%2), %%xmm0\n\t"
                         "movdqu (%3), %%xmm1\n\t"
                         "paddq %%xmm1, %%xmm0\n\t"
                         "movdqu %%xmm0, (%0)\n\t"
                         "pshufd $0x1B, %%xmm0, %%xmm2\n\t"
                         "movdqu %%xmm2, (%1)"
                         : : "r"(&sum), "r"(&shuffled), "r"(&first), "r"(&second)
                         : "xmm0", "xmm1", "xmm2", "memory");
    return sum.lanes[0] == 0x00000000UL && sum.lanes[1] == 0x00000004UL &&
           sum.lanes[2] == 0x00000000UL && sum.lanes[3] == 0x80000000UL &&
           shuffled.lanes[0] == sum.lanes[3] && shuffled.lanes[1] == sum.lanes[2] &&
           shuffled.lanes[2] == sum.lanes[1] && shuffled.lanes[3] == sum.lanes[0];
}

/* One thread's rounds: load its own values into XMM0..XMM7, let the other
   threads run (each with its own values), read the registers back. Returns
   the number of rounds whose registers came back changed. */
__attribute__((target("sse2")))
static DWORD WINAPI XmmStateThread(PVOID parameter)
{
    DWORD seed = (DWORD)(ULONG_PTR)parameter, round, switches, i, lost = 0;
    XMM_VALUE written[8], read[8];
    for (round = 0; round < STATE_ROUNDS; round++) {
        for (i = 0; i < 8; i++) {
            written[i].lanes[0] = seed * 0x01000193UL ^ (round << 8) ^ i;
            written[i].lanes[1] = ~written[i].lanes[0];
            written[i].lanes[2] = written[i].lanes[0] + 0x9E3779B9UL;
            written[i].lanes[3] = seed ^ (i << 24) ^ round;
        }
        __asm__ __volatile__("movdqu 0(%0), %%xmm0\n\t"   "movdqu 16(%0), %%xmm1\n\t"
                             "movdqu 32(%0), %%xmm2\n\t"  "movdqu 48(%0), %%xmm3\n\t"
                             "movdqu 64(%0), %%xmm4\n\t"  "movdqu 80(%0), %%xmm5\n\t"
                             "movdqu 96(%0), %%xmm6\n\t"  "movdqu 112(%0), %%xmm7"
                             : : "r"(written)
                             : "xmm0", "xmm1", "xmm2", "xmm3", "xmm4", "xmm5", "xmm6", "xmm7", "memory");
        for (switches = 0; switches < SWITCHES_PER_ROUND; switches++) Sleep(0);  /* give up the processor */
        __asm__ __volatile__("movdqu %%xmm0, 0(%0)\n\t"   "movdqu %%xmm1, 16(%0)\n\t"
                             "movdqu %%xmm2, 32(%0)\n\t"  "movdqu %%xmm3, 48(%0)\n\t"
                             "movdqu %%xmm4, 64(%0)\n\t"  "movdqu %%xmm5, 80(%0)\n\t"
                             "movdqu %%xmm6, 96(%0)\n\t"  "movdqu %%xmm7, 112(%0)"
                             : : "r"(read) : "memory");
        for (i = 0; i < 8 * 4; i++) {
            if (((DWORD *)read)[i] != ((DWORD *)written)[i]) { lost++; break; }
        }
    }
    return lost;
}

static void CheckSse2State(void)
{
    HANDLE threads[STATE_THREADS];
    DWORD changed[STATE_THREADS];
    DWORD lost = 0, started = 0, waited = WAIT_FAILED_, i;
    for (i = 0; i < STATE_THREADS; i++) {
        threads[i] = CreateThread(NULL, 0, XmmStateThread, (PVOID)(ULONG_PTR)(0x5A5A0000UL + i), 0, NULL);
        if (threads[i] != NULL) started++;
        changed[i] = STATE_ROUNDS;                  /* until the thread says otherwise */
    }
    /* All of them ended. Windows XP answers the wait for all four with
       WAIT_OBJECT_0, and so does Windows 2000 + ExWrapper (its ntdll answers
       as XP's kernel does; test/waitalltest.c holds it to that); any
       WAIT_OBJECT_0 + n is taken to mean the same here -- what this check is
       about is the XMM registers. */
    if (started == STATE_THREADS) waited = WaitForMultipleObjects(STATE_THREADS, threads, TRUE, STATE_TIMEOUT_MS);
    for (i = 0; i < STATE_THREADS; i++) {
        if (threads[i] == NULL) continue;
        if (waited < STATE_THREADS && !GetExitCodeThread(threads[i], &changed[i])) changed[i] = STATE_ROUNDS;
        lost += changed[i];
        CloseHandle(threads[i]);
    }
    Verdict(started == STATE_THREADS && waited < STATE_THREADS && lost == 0, "sse2-state-kept");
    Emit(" threads="); EmitDecimal(started);
    Emit(" rounds="); EmitDecimal(STATE_ROUNDS);
    Emit(" rounds-changed=");
    for (i = 0; i < STATE_THREADS; i++) { EmitDecimal(changed[i]); Emit(i + 1 < STATE_THREADS ? "," : ""); }
    if (waited >= STATE_THREADS) { Emit(" wait="); EmitHex(waited); }
    Emit("\r\n");
}

void __stdcall start(void)
{
    CPUID_RESULT features, extended;
    char vendor[13];
    FEATURE_CHECK checks[6];
    BOOL hasFpu, isAmd;
    DWORD i, maxExtended;

    Emit("PROCFEAT: START\r\n");
    if (!HasCpuid()) {
        Emit("PROCFEAT: INFO a processor without CPUID: Windows XP reports no features; nothing checked\r\n");
        Emit("PROCFEAT: RESULT pass=0 fail=0\r\n");
        ExitProcess(0);
    }
    CpuVendor(vendor);
    Cpuid(1, &features);
    Cpuid(0x80000000UL, &extended);
    maxExtended = extended.eax;
    extended.edx = 0;
    isAmd = SameText(vendor, "AuthenticAMD");
    if (maxExtended >= CPUID_EXTENDED_FEATURES_LEAF) Cpuid(CPUID_EXTENDED_FEATURES_LEAF, &extended);
    Emit("PROCFEAT: INFO vendor="); Emit(vendor);
    Emit(" family-model-stepping="); EmitHex(features.eax);
    Emit(" edx="); EmitHex(features.edx);
    Emit(" extended-edx="); EmitHex(extended.edx);
    Emit(" reported=");
    for (i = 0; i < 16; i++) Emit(IsProcessorFeaturePresent(i) ? "1" : "0");
    Emit("\r\n");

    {
        hasFpu = (features.edx & CPUID_FPU) != 0;
        for (i = 0; i < 6; i++) checks[i].decided = TRUE;
        checks[0].feature = PF_COMPARE_EXCHANGE_DOUBLE_;  checks[0].check = "pf-2-cmpxchg8b";
        checks[0].expected = (features.edx & CPUID_CX8) != 0;
        checks[1].feature = PF_MMX_INSTRUCTIONS_AVAILABLE_; checks[1].check = "pf-3-mmx";
        checks[1].expected = hasFpu && (features.edx & CPUID_MMX) != 0;
        checks[2].feature = PF_XMMI_INSTRUCTIONS_AVAILABLE_; checks[2].check = "pf-6-sse";
        checks[2].expected = hasFpu && (features.edx & CPUID_FXSR) != 0 && (features.edx & CPUID_SSE) != 0;
        checks[3].feature = PF_3DNOW_INSTRUCTIONS_AVAILABLE_; checks[3].check = "pf-7-3dnow";
        checks[3].expected = (extended.edx & CPUID_AMD_3DNOW) != 0;
        checks[3].decided = isAmd || !checks[3].expected;  /* another vendor's 3DNow!: shown only */
        checks[4].feature = PF_RDTSC_INSTRUCTION_AVAILABLE_; checks[4].check = "pf-8-rdtsc";
        checks[4].expected = (features.edx & CPUID_TSC) != 0;
        checks[5].feature = PF_XMMI64_INSTRUCTIONS_AVAILABLE_; checks[5].check = "pf-10-sse2";
        checks[5].expected = hasFpu && (features.edx & CPUID_FXSR) != 0 && (features.edx & CPUID_SSE2) != 0;
        for (i = 0; i < 6; i++) {
            BOOL reported = IsProcessorFeaturePresent(checks[i].feature) != FALSE;
            if (!checks[i].decided) {
                Emit("PROCFEAT: INFO ");
                Emit(checks[i].check);
                Emit(" reported="); EmitDecimal(reported);
                Emit(" (3DNow! on a processor not made by AMD)\r\n");
                continue;
            }
            Verdict(reported == checks[i].expected, checks[i].check);
            Emit(" reported="); EmitDecimal(reported);
            Emit(" expected="); EmitDecimal(checks[i].expected);
            Emit("\r\n");
        }
        if (IsProcessorFeaturePresent(PF_XMMI64_INSTRUCTIONS_AVAILABLE_)) {
            Verdict(Sse2Computes(), "sse2-runs");
            Emit("\r\n");
            CheckSse2State();
        }
    }
    Emit("PROCFEAT: RESULT pass="); EmitDecimal((DWORD)g_passed);
    Emit(" fail="); EmitDecimal((DWORD)g_failed);
    Emit("\r\n");
    ExitProcess((UINT)g_failed);
}
