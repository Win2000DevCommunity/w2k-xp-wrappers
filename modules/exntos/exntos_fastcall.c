/*============================================================================
 * exntos_fastcall.c -- Windows XP's fast system calls (SYSENTER) on Windows
 *                      2000: the kernel's part (DEFERRED_LOWLEVEL.md, A10).
 *
 * WHAT WINDOWS XP DOES (ntoskrnl and ntdll 5.1.2600.5512, read with symbols)
 * ---------------------------------------------------------------------------
 * A program enters the kernel through ntdll's stub of the service:
 *     mov eax, <service>; mov edx, 7FFE0300h; call [edx]; ret <arguments>
 * 7FFE0300h is SharedUserData->SystemCall, which the kernel sets when it maps
 * ntdll (PspLookupKernelUserEntryPoints): ntdll!KiFastSystemCall
 *     mov edx, esp; sysenter
 * when every processor has SYSENTER (KiGetFeatureBits: CPUID's SEP bit, but
 * not on an Intel Pentium Pro before model 3 stepping 3, which reports it
 * without supporting it), ntdll!KiIntSystemCall
 *     lea edx, [esp+8]; int 2Eh; ret
 * otherwise; SharedUserData->SystemCallReturn (7FFE0304h) holds
 * ntdll!KiFastSystemCallRet, a `ret`. On each processor the kernel loads the
 * three SYSENTER registers (KiLoadFastSyscallMachineSpecificRegisters):
 * SYSENTER_CS = the kernel's code selector, SYSENTER_EIP = KiFastCallEntry,
 * SYSENTER_ESP = the processor's DPC stack -- and loads them again after
 * every sleep state, which loses them (KeRestoreProcessorSpecificFeatures).
 *
 * KiFastCallEntry switches to the thread's kernel stack (the TSS's Esp0) and
 * builds there the frame an `int 2Eh` from user mode would have built: SS
 * 23h, ESP = EDX (the caller's), EFLAGS with IF set (SYSENTER clears it),
 * CS 1Bh, EIP = SharedUserData->SystemCallReturn; the caller's arguments are
 * at EDX + 8, past the two return addresses (into the stub, into its caller).
 * From there the service is dispatched and the thread returns as from any
 * system call. Two cases need care, and XP's kernel has both:
 *   * a caller that single-steps into SYSENTER (a debugger: TF set). The
 *     processor raises the debug trap at KiFastCallEntry's first instruction,
 *     on the SYSENTER stack; KiTrap01 recognises that address, clears TF and
 *     resumes at KiFastCallEntry2, which builds the same frame with TF set,
 *     so the debugger stops again once the call returns;
 *   * a virtual-8086 thread (NTVDM) executing SYSENTER: its TSS Esp0 leaves
 *     room for the V86 segment fields, so the frame would not be where the
 *     thread's trap frame is. KiFastCallEntry compares and, on a mismatch,
 *     reports an invalid opcode in virtual-8086 mode (KiTrap06).
 *
 * WHAT WINDOWS 2000 HAS
 * ---------------------
 * Windows 2000's ntdll enters every service with `int 2Eh` (KiSystemService),
 * its kernel never loads the SYSENTER registers and never sets KeFeatureBits'
 * KF_FAST_SYSCALL (5.0.2195.7045: 2FFEh on an SSE2 processor), and its
 * SharedUserData ends before SystemCall (both words 0). Its KiSystemService
 * starts from exactly the frame `int 2Eh` leaves; its system-call exit tests
 * KF_FAST_SYSCALL and, without it, returns with `iretd`, which restores
 * everything the frame holds.
 *
 * WHAT THIS FILE DOES
 * -------------------
 * It is XP's kernel part, on Windows 2000's own dispatcher:
 *   * the entry (ExnFastCallEntry, below) is XP's KiFastCallEntry up to the
 *     frame an `int 2Eh` leaves, then jumps to Windows 2000's KiSystemService
 *     -- the handler of the machine's own interrupt descriptor 2Eh -- which
 *     dispatches the service, delivers APCs and user-mode callbacks and
 *     returns exactly as after `int 2Eh`. KF_FAST_SYSCALL is left clear, so
 *     the return is Windows 2000's `iretd`: the caller's EFLAGS and TF come
 *     back as XP's SYSEXIT path brings them back (XP restores EFLAGS too, and
 *     takes `iretd` whenever TF is set);
 *   * XP's single-step case: a filter in front of the processor's debug trap
 *     (interrupt descriptor 1) resumes the entry without TF when the trap
 *     came at the entry's first instruction, and passes every other debug
 *     trap to Windows 2000's own KiTrap01 untouched;
 *   * XP's virtual-8086 case: the same comparison, the same frame to Windows
 *     2000's own KiTrap06;
 *   * the sleep states: XP loads the registers again before any thread runs
 *     after waking; Windows 2000 calls nothing that could. A filter in front
 *     of the general-protection fault (interrupt descriptor 0Dh) loads them
 *     again on the processor where SYSENTER faulted because they were lost
 *     (#GP(0) from user mode while that processor's SYSENTER_CS is 0) and
 *     runs the instruction again; every other fault goes to Windows 2000's
 *     KiTrap0D untouched. The power callback also loads them on every
 *     processor once the machine is back in S0;
 *   * SharedUserData->SystemCallReturn and SystemCall from the machine's own
 *     ntdll -- the system DLL every process has mapped at the same base --
 *     whose KiFastSystemCall, KiFastSystemCallRet and KiIntSystemCall must
 *     be exactly XP's code. The kernel maps it into the System process only
 *     after its boot drivers have started (PsLocateSystemDll, which
 *     IoInitSystem calls between the boot and the system-start drivers), and
 *     ExNtos.sys is a boot driver, so at boot the setup runs when the first
 *     process, smss, is created -- before any user-mode instruction, as XP's
 *     PspLookupKernelUserEntryPoints runs in that same phase; started later
 *     (by the installer), the driver sets up at once.
 *
 * Nothing in the machine's system binaries is changed: the processor's own
 * registers and interrupt descriptors take the new entries, as on XP the
 * kernel's do. Only Windows 2000's kernel (5.0) is taken: the entries depend
 * on its thread, processor-block and stack layouts. A machine whose ntdll has
 * no such exports (the driver started before the restart that brings the
 * augmented ntdll), whose SharedUserData words are already someone else's,
 * whose processors lack SYSENTER, or on which something else already uses
 * SYSENTER, keeps Windows 2000's way; SystemCall then holds KiIntSystemCall
 * when ntdll has it, as on XP without SYSENTER.
 *
 * Every ntdll routine that calls through SystemCall also works without this
 * driver (modules/exsetupgui/exaugment.c, tools/sysdll_routines.py): with
 * SystemCall 0 -- Windows 2000's own value, the driver not loaded (safe mode,
 * Last Known Good, a disabled service) -- it takes the `int 2Eh` itself.
 *
 * STOPPING
 * --------
 * Once the entries are in service they stay until the restart, as XP's
 * kernel keeps its own: the driver takes its unload routine away
 * (ExnKeepLoadedUntilRestart). A thread may have read SystemCall and be on
 * its way to SYSENTER -- between the two instructions of KiFastSystemCall,
 * suspended there by its program or a debugger, or waiting to run on a busy
 * machine -- for any length of time, and nothing tells when the last such
 * thread has passed: a SYSENTER after the registers were cleared would fault
 * in the program. The uninstaller therefore disables the service and deletes
 * it, and the restart brings Windows 2000's way back; an upgrade's new driver
 * file replaces this one at the restart, as any file in use.
 *
 * A driver that has not put the entries in service (an older ntdll, a
 * processor without SYSENTER) stops as before. Should an unload ever find
 * them installed all the same, it retires them as safely as it can: SystemCall
 * points at KiIntSystemCall, so every routine that reads it from then on
 * enters with `int 2Eh`; two seconds later SYSENTER_CS goes back to 0 and the
 * two interrupt descriptors to Windows 2000's own handlers. SystemCall and
 * SystemCallReturn keep valid ntdll addresses until the restart rather than
 * going back to 0: a program that read them (XP-aware code calling
 * [7FFE0300h]) keeps working.
 *============================================================================*/
#include "exntos.h"

/*----------------------------------------------------------------------------
 * The processor's and the kernel's numbers this file depends on.
 *--------------------------------------------------------------------------*/
/* Model-specific registers of SYSENTER (Intel SDM vol. 3, "SYSENTER"). */
#define MSR_SYSENTER_CS                     0x174
#define MSR_SYSENTER_ESP                    0x175
#define MSR_SYSENTER_EIP                    0x176

/* The kernel's code selector, which SYSENTER_CS takes (KGDT_R0_CODE). */
#define KERNEL_CODE_SELECTOR                0x08

/* CPUID. */
#define EFLAGS_ID                           0x00200000UL
#define CPUID_VENDOR_LEAF                   0
#define CPUID_SIGNATURE_LEAF                1
#define CPUID_EDX_SEP                       0x00000800UL  /* SYSENTER / SYSEXIT (bit 11) */
/* "GenuineIntel" as CPUID leaf 0 returns it in EBX, EDX, ECX. */
#define CPUID_INTEL_EBX                     0x756E6547UL  /* "Genu" */
#define CPUID_INTEL_EDX                     0x49656E69UL  /* "ineI" */
#define CPUID_INTEL_ECX                     0x6C65746EUL  /* "ntel" */
/* Windows XP's Pentium Pro rule: an Intel family-6 processor whose
   (model << 8) | stepping is below this reports SEP without supporting it. */
#define INTEL_FAMILY_PENTIUM_PRO            6
#define INTEL_FIRST_WORKING_SYSENTER_STEP   0x0303

/* The current processor's KPCR, through FS in kernel mode (x86, Windows 2000
   and XP alike): its interrupt descriptor table and processor number. */
#define KPCR_IDT                            0x38
#define KPCR_NUMBER                         0x51

/* An interrupt descriptor (x86): the handler's offset in two halves around
   the selector and the access word. */
typedef struct _IDT_GATE {
    USHORT OffsetLow;
    USHORT Selector;
    USHORT Access;                  /* P, DPL, type */
    USHORT OffsetHigh;
} IDT_GATE;

#define IDT_VECTOR_DEBUG                    0x01          /* #DB: KiTrap01                 */
#define IDT_VECTOR_INVALID_OPCODE           0x06          /* #UD: KiTrap06                 */
#define IDT_VECTOR_GENERAL_PROTECTION       0x0D          /* #GP: KiTrap0D                 */
#define IDT_VECTOR_SYSTEM_SERVICE           0x2E          /* int 2Eh: KiSystemService      */
/* Access words: present, the descriptor privilege level, the gate type. */
#define IDT_ACCESS_PRESENT                  0x8000
#define IDT_ACCESS_TYPE_MASK                0x1F00
#define IDT_ACCESS_INTERRUPT_GATE_32        0x0E00
#define IDT_ACCESS_TRAP_GATE_32             0x0F00

/* KUSER_SHARED_DATA, writable by the kernel at 0xFFDF0000 (read-only at
   0x7FFE0000 in every process): Windows XP's two words. */
#define KERNEL_SHARED_USER_DATA             0xFFDF0000UL
#define SHARED_DATA_SYSTEM_CALL             0x300         /* ntdll's entry: SYSENTER or int 2Eh */
#define SHARED_DATA_SYSTEM_CALL_RETURN      0x304         /* where the kernel returns to         */

/* The most processors a Windows 2000 machine has (KAFFINITY's bits). */
#define MAXIMUM_PROCESSORS                  32

/* The stack SYSENTER switches to: in use only until the entry has switched
   to the thread's own kernel stack -- and by a debug trap taken on the
   entry's instructions (the single-step case, or a kernel debugger's
   breakpoint there) -- so each processor gets one of the size of XP's DPC
   stack, which XP uses for the same moment. */
#define SYSENTER_STACK_BYTES                0x3000
#define SYSENTER_STACK_TAG                  0x43537845UL  /* 'ExSC' */

/* How long the unload waits, between pointing SystemCall at KiIntSystemCall
   and clearing the SYSENTER registers, for a thread that had just read the
   old value (a relative time, in 100-ns units; see STOPPING). */
#define FAST_CALL_RETIREMENT_DELAY          (-20000000LL) /* 2 seconds */
/* How often the unload looks whether a setup that a process creation started
   has finished, and how long it lets a process-creation callback that had
   just been called leave this driver's code (Windows 2000's callbacks have no
   rundown protection). */
#define SETUP_FINISHED_POLL_INTERVAL        (-100000LL)   /* 10 milliseconds */
#define CALLBACK_LEAVE_DELAY                (-1000000LL)  /* 100 milliseconds */

/* The only kernel these entries are made for (PsGetVersion). */
#define WINDOWS_2000_MAJOR_VERSION          5
#define WINDOWS_2000_MINOR_VERSION          0

/* The power callback's notification of a sleep state (PO_CB_SYSTEM_STATE_LOCK):
   Argument2 is 0 before the machine sleeps and 1 once it is back in S0. */
#define POWER_STATE_CALLBACK_SYSTEM_STATE   3
#define POWER_STATE_BACK_IN_S0              1

/* ntdll's code that must be Windows XP's, byte for byte, before SystemCall
   may point at it. */
static const UCHAR kXpFastSystemCall[4]    = { 0x8B, 0xD4, 0x0F, 0x34 };              /* mov edx, esp; sysenter */
static const UCHAR kXpFastSystemCallRet[1] = { 0xC3 };                                /* ret                    */
static const UCHAR kXpIntSystemCall[7]     = { 0x8D, 0x54, 0x24, 0x08, 0xCD, 0x2E, 0xC3 }; /* lea edx,[esp+8]; int 2Eh; ret */

/*----------------------------------------------------------------------------
 * What the entries below read, and what the stop puts back. The entries run
 * with interrupts off and address these through SS (the kernel's flat stack
 * segment) until they have loaded DS: nothing here may be paged out, and
 * nothing is (a driver's .data is resident).
 *--------------------------------------------------------------------------*/
/* Windows 2000's own handlers (the same on every processor; checked). */
ULONG g_windowsSystemServiceHandler = 0;          /* interrupt descriptor 2Eh  */
ULONG g_windowsInvalidOpcodeHandler = 0;          /* interrupt descriptor 06h  */
ULONG g_windowsDebugTrapHandler = 0;              /* interrupt descriptor 01h  */
ULONG g_windowsGeneralProtectionHandler = 0;      /* interrupt descriptor 0Dh  */
/* The top of each processor's SYSENTER stack, by processor number. */
ULONG g_sysenterStackTop[MAXIMUM_PROCESSORS] = { 0 };
/* Non-zero while every processor's registers and descriptors are this
   file's: the general-protection filter then reloads lost registers. */
volatile LONG g_fastSystemCallsInstalled = 0;

/* What the start found and changed. */
static PVOID   g_sysenterStack[MAXIMUM_PROCESSORS];
static ULONG   g_ntdllFastSystemCall;             /* KiFastSystemCall    */
static ULONG   g_ntdllFastSystemCallReturn;       /* KiFastSystemCallRet */
static ULONG   g_ntdllInterruptSystemCall;        /* KiIntSystemCall     */
static BOOLEAN g_sharedDataPointersSet;
static PVOID   g_powerStateCallbackObject;
static PVOID   g_powerStateCallbackRegistration;
static ULONG   g_ntdllBase;                       /* from ntdll's file header; 0 until read */
static volatile LONG g_processNotifyRegistered;   /* ProcessCreated is registered */
static volatile LONG g_setUpTaken;                /* the first to take it runs the setup */
static volatile LONG g_setUpFinished;             /* that setup has returned */

/* The entries, defined in the assembly below. */
void ExnFastCallEntry(void);
void ExnFastCallEntryAfterSingleStep(void);
void ExnDebugTrapFilter(void);
void ExnGeneralProtectionFilter(void);
void ExnLoadSysenterRegistersHere(void);          /* clobbers EAX, ECX, EDX */

/*----------------------------------------------------------------------------
 * The entries (x86 assembly). Each says what the processor hands it and what
 * Windows 2000's handler it ends in expects.
 *
 * The frame an `int 2Eh` from user mode leaves at TSS.Esp0, from the top:
 *     SS (23h), ESP, EFLAGS, CS (1Bh), EIP
 * with EAX = the service number and EDX = the caller's arguments -- what
 * Windows 2000's KiSystemService starts from (it then pushes the error code,
 * the registers and the user's FS, which it saves as it finds it: 3Bh).
 *--------------------------------------------------------------------------*/
__asm__(
    ".text\n"
    ".intel_syntax noprefix\n"

    /* ExnFastCallEntry -- SYSENTER_EIP. The processor has loaded CS 08h,
       SS 10h and ESP = this processor's SYSENTER stack, cleared IF and VM,
       and left everything else as the caller had it: EAX = the service
       number, EDX = the caller's ESP (ntdll!KiFastSystemCall: mov edx, esp),
       which points at the return address into the stub; the stub's caller's
       return address follows, then the arguments. */
    ".p2align 4\n"
    ".globl _ExnFastCallEntry\n"
    "_ExnFastCallEntry:\n"
    "    mov     ecx, 0x23\n"                     /* KGDT_R3_DATA | 3: the flat data selector */
    "    mov     ds, ecx\n"
    "    mov     es, ecx\n"
    "    mov     ecx, 0x30\n"                     /* KGDT_R0_PCR: this processor's KPCR */
    "    mov     fs, ecx\n"
    "    mov     ecx, dword ptr fs:[0x40]\n"      /* KPCR.TSS */
    "    mov     esp, dword ptr [ecx + 4]\n"      /* TSS.Esp0: where an interrupt's frame goes */
    "    push    0x23\n"                          /* frame: SS     */
    "    push    edx\n"                           /* frame: ESP    */
    "    pushfd\n"                                /* frame: EFLAGS, before any instruction changes them */
    "_ExnFastCallBuildFrame:\n"
    "    push    2\n"
    "    add     edx, 8\n"                        /* EDX = the caller's arguments */
    "    popfd\n"                                 /* the kernel runs with clean flags (IF still clear) */
    "    or      byte ptr [esp + 1], 2\n"         /* frame's EFLAGS: IF, as user mode always runs */
    "    mov     ecx, dword ptr fs:[0x124]\n"     /* KPCR.PrcbData.CurrentThread */
    "    mov     ecx, dword ptr [ecx + 0x18]\n"   /* KTHREAD.InitialStack */
    "    sub     ecx, 0x22C\n"                    /* - floating-point area (210h) - V86 segment fields (10h)
                                                    - the three frame words pushed (0Ch) */
    "    cmp     ecx, esp\n"                      /* Esp0 of a thread running protected-mode code? */
    "    jne     _ExnFastCallFromVirtual8086\n"
    "    push    0x1B\n"                          /* frame: CS (KGDT_R3_CODE | 3) */
    "    push    dword ptr ds:[0xFFDF0304]\n"     /* frame: EIP = SharedUserData->SystemCallReturn */
    "    mov     ecx, 0x3B\n"                     /* KGDT_R3_TEB | 3: FS as user mode has it */
    "    mov     fs, ecx\n"
    "    jmp     dword ptr ds:[_g_windowsSystemServiceHandler]\n"   /* Windows 2000's KiSystemService */

    /* ExnFastCallEntryAfterSingleStep -- where the debug-trap filter resumes
       SYSENTER when the caller had TF set (XP's KiFastCallEntry2): the same
       entry, the frame's EFLAGS with TF, so the debugger stops again after
       the call returns. Interrupts are still off (the trap's EFLAGS). */
    ".p2align 4\n"
    ".globl _ExnFastCallEntryAfterSingleStep\n"
    "_ExnFastCallEntryAfterSingleStep:\n"
    "    mov     ecx, 0x23\n"
    "    mov     ds, ecx\n"
    "    mov     es, ecx\n"
    "    mov     ecx, 0x30\n"
    "    mov     fs, ecx\n"
    "    mov     ecx, dword ptr fs:[0x40]\n"
    "    mov     esp, dword ptr [ecx + 4]\n"
    "    push    0x23\n"
    "    push    edx\n"
    "    pushfd\n"
    "    or      byte ptr [esp + 1], 1\n"         /* frame's EFLAGS: TF */
    "    jmp     _ExnFastCallBuildFrame\n"

    /* A virtual-8086 thread executed SYSENTER (its Esp0 leaves room for the
       V86 segment fields, so it differs from InitialStack - 220h): Windows
       XP's answer, an invalid opcode in virtual-8086 mode at 1Bh:0 -- the
       frame XP's KiFastCallEntry builds for KiTrap06, here for Windows
       2000's own KiTrap06. FS stays the KPCR's, as in XP's path. */
    "_ExnFastCallFromVirtual8086:\n"
    "    mov     ecx, dword ptr fs:[0x40]\n"
    "    mov     esp, dword ptr [ecx + 4]\n"
    "    push    0\n"                             /* V86 GS */
    "    push    0\n"                             /* V86 FS */
    "    push    0\n"                             /* V86 DS */
    "    push    0\n"                             /* V86 ES */
    "    push    0x23\n"                          /* SS     */
    "    push    0\n"                             /* ESP    */
    "    push    0x20202\n"                       /* EFLAGS: VM, IF */
    "    push    0x1B\n"                          /* CS     */
    "    push    0\n"                             /* EIP    */
    "    jmp     dword ptr ds:[_g_windowsInvalidOpcodeHandler]\n"   /* Windows 2000's KiTrap06 */

    /* ExnDebugTrapFilter -- interrupt descriptor 1. The processor has pushed
       EIP, CS and EFLAGS of what trapped (no error code). A trap at the
       entry's first instruction is the single-step case: resume the entry
       without TF. Every other one goes to Windows 2000's KiTrap01 with the
       stack exactly as the processor left it. */
    ".p2align 4\n"
    ".globl _ExnDebugTrapFilter\n"
    "_ExnDebugTrapFilter:\n"
    "    cmp     dword ptr ss:[esp], offset _ExnFastCallEntry\n"
    "    je      _ExnDebugTrapAtFastCallEntry\n"
    "    jmp     dword ptr ss:[_g_windowsDebugTrapHandler]\n"
    "_ExnDebugTrapAtFastCallEntry:\n"
    "    mov     dword ptr ss:[esp], offset _ExnFastCallEntryAfterSingleStep\n"
    "    and     dword ptr ss:[esp + 8], 0xFFFFFEFF\n"   /* TF off for the entry itself */
    "    iretd\n"                                        /* same privilege: EIP, CS, EFLAGS */

    /* ExnGeneralProtectionFilter -- interrupt descriptor 0Dh. The processor
       has pushed the error code, EIP, CS and EFLAGS (and, from user mode,
       ESP and SS). SYSENTER raises #GP(0) when SYSENTER_CS is 0 -- after a
       sleep state, before anything loaded the registers again. Such a fault
       from user mode (not virtual-8086 mode), while this file's entries are
       installed and this processor's SYSENTER_CS is 0, loads the registers
       and runs the instruction again; should it not have been SYSENTER, it
       faults again with the registers loaded and goes on to Windows 2000.
       Every other fault goes to Windows 2000's KiTrap0D untouched. */
    ".p2align 4\n"
    ".globl _ExnGeneralProtectionFilter\n"
    "_ExnGeneralProtectionFilter:\n"
    "    test    dword ptr ss:[esp + 0x0C], 0x20000\n"   /* EFLAGS.VM: virtual-8086 mode */
    "    jnz     _ExnGeneralProtectionToWindows\n"
    "    test    byte ptr ss:[esp + 8], 1\n"             /* CS of kernel mode */
    "    jz      _ExnGeneralProtectionToWindows\n"
    "    cmp     dword ptr ss:[esp], 0\n"                /* error code 0 */
    "    jne     _ExnGeneralProtectionToWindows\n"
    "    cmp     dword ptr ss:[_g_fastSystemCallsInstalled], 0\n"
    "    je      _ExnGeneralProtectionToWindows\n"
    "    push    eax\n"
    "    push    ecx\n"
    "    push    edx\n"
    "    mov     ecx, 0x174\n"                           /* SYSENTER_CS */
    "    rdmsr\n"
    "    test    eax, eax\n"
    "    jnz     _ExnGeneralProtectionNotLostRegisters\n"
    "    call    _ExnLoadSysenterRegistersHere\n"
    "    pop     edx\n"
    "    pop     ecx\n"
    "    pop     eax\n"
    "    add     esp, 4\n"                               /* the error code */
    "    iretd\n"                                        /* run the faulting instruction again */
    "_ExnGeneralProtectionNotLostRegisters:\n"
    "    pop     edx\n"
    "    pop     ecx\n"
    "    pop     eax\n"
    "_ExnGeneralProtectionToWindows:\n"
    "    jmp     dword ptr ss:[_g_windowsGeneralProtectionHandler]\n"

    /* ExnLoadSysenterRegistersHere -- XP's KiLoadFastSyscallMachineSpecific-
       Registers for the processor it runs on: SYSENTER_ESP = its stack,
       SYSENTER_EIP = the entry, SYSENTER_CS last (SYSENTER works from that
       moment). Called with interrupts off or from a thread bound to the
       processor; clobbers EAX, ECX, EDX; FS as it found it. */
    ".p2align 4\n"
    ".globl _ExnLoadSysenterRegistersHere\n"
    "_ExnLoadSysenterRegistersHere:\n"
    "    push    fs\n"
    "    mov     ecx, 0x30\n"
    "    mov     fs, ecx\n"
    "    movzx   ecx, byte ptr fs:[0x51]\n"              /* KPCR.Number */
    "    pop     fs\n"
    "    mov     eax, dword ptr ss:[_g_sysenterStackTop + ecx*4]\n"
    "    xor     edx, edx\n"
    "    mov     ecx, 0x175\n"                           /* SYSENTER_ESP */
    "    wrmsr\n"
    "    mov     eax, offset _ExnFastCallEntry\n"
    "    xor     edx, edx\n"
    "    mov     ecx, 0x176\n"                           /* SYSENTER_EIP */
    "    wrmsr\n"
    "    mov     eax, 0x08\n"                            /* KGDT_R0_CODE */
    "    xor     edx, edx\n"
    "    mov     ecx, 0x174\n"                           /* SYSENTER_CS */
    "    wrmsr\n"
    "    ret\n"

    ".att_syntax prefix\n"
);

/*----------------------------------------------------------------------------
 * The processor.
 *--------------------------------------------------------------------------*/
static BOOLEAN ProcessorHasCpuidInstruction(void)
{
    ULONG before, after;
    __asm__ __volatile__("pushfl\n\t"
                         "popl %0\n\t"
                         "movl %0, %1\n\t"
                         "xorl %2, %1\n\t"
                         "pushl %1\n\t"
                         "popfl\n\t"
                         "pushfl\n\t"
                         "popl %1\n\t"
                         "pushl %0\n\t"
                         "popfl"                          /* EFLAGS as they were */
                         : "=&r"(before), "=&r"(after)
                         : "i"(EFLAGS_ID));
    return ((before ^ after) & EFLAGS_ID) != 0;
}

static void CpuidLeaf(ULONG leaf, ULONG *eax, ULONG *ebx, ULONG *ecx, ULONG *edx)
{
    ULONG a = leaf, b, c = 0, d;
    __asm__ __volatile__("cpuid" : "+a"(a), "=b"(b), "+c"(c), "=d"(d));
    *eax = a;
    *ebx = b;
    *ecx = c;
    *edx = d;
}

static ULONG ReadModelSpecificRegisterLow(ULONG msr)
{
    ULONG low, high;
    __asm__ __volatile__("rdmsr" : "=a"(low), "=d"(high) : "c"(msr));
    (void)high;
    return low;
}

static void WriteModelSpecificRegister(ULONG msr, ULONG low)
{
    __asm__ __volatile__("wrmsr" : : "c"(msr), "a"(low), "d"(0) : "memory");
}

/* Windows XP's KF_FAST_SYSCALL for the processor this thread runs on
   (KiGetFeatureBits): CPUID's SEP bit, not on an Intel Pentium Pro before
   model 3 stepping 3. */
static BOOLEAN ThisProcessorHasXpFastSystemCall(void)
{
    ULONG maximumLeaf, vendorEbx, vendorEcx, vendorEdx, signature, unusedEbx, unusedEcx, features;
    ULONG family, modelAndStepping;
    if (!ProcessorHasCpuidInstruction()) return FALSE;
    CpuidLeaf(CPUID_VENDOR_LEAF, &maximumLeaf, &vendorEbx, &vendorEcx, &vendorEdx);
    if (maximumLeaf < CPUID_SIGNATURE_LEAF) return FALSE;
    CpuidLeaf(CPUID_SIGNATURE_LEAF, &signature, &unusedEbx, &unusedEcx, &features);
    if ((features & CPUID_EDX_SEP) == 0) return FALSE;
    family = (signature >> 8) & 0x0F;
    modelAndStepping = (((signature >> 4) & 0x0F) << 8) | (signature & 0x0F);
    if (vendorEbx == CPUID_INTEL_EBX && vendorEdx == CPUID_INTEL_EDX && vendorEcx == CPUID_INTEL_ECX &&
        family == INTEL_FAMILY_PENTIUM_PRO && modelAndStepping < INTEL_FIRST_WORKING_SYSENTER_STEP)
        return FALSE;
    return TRUE;
}

/*----------------------------------------------------------------------------
 * The interrupt descriptors of the processor this thread runs on.
 *--------------------------------------------------------------------------*/
static IDT_GATE *ThisProcessorsInterruptTable(void)
{
    IDT_GATE *table;
    __asm__ __volatile__("movl %%fs:0x38, %0" : "=r"(table));     /* KPCR.IDT */
    return table;
}

static ULONG ThisProcessorsNumber(void)
{
    UCHAR number;
    __asm__ __volatile__("movb %%fs:0x51, %0" : "=q"(number));     /* KPCR.Number */
    return number;
}

static ULONG GateHandler(const IDT_GATE *gate)
{
    return ((ULONG)gate->OffsetHigh << 16) | gate->OffsetLow;
}

/* A present 32-bit interrupt or trap gate to the kernel's code: one whose
   handler this file may read, chain to, or stand in front of. */
static BOOLEAN IsKernelGate(const IDT_GATE *gate)
{
    USHORT type = (USHORT)(gate->Access & IDT_ACCESS_TYPE_MASK);
    return (gate->Access & IDT_ACCESS_PRESENT) != 0 && gate->Selector == KERNEL_CODE_SELECTOR &&
           (type == IDT_ACCESS_INTERRUPT_GATE_32 || type == IDT_ACCESS_TRAP_GATE_32) &&
           GateHandler(gate) >= 0x80000000UL;
}

/* The same, an interrupt gate: the processor clears IF on the way in. The two
   filters rely on it -- the general-protection filter must find the same
   processor's registers that faulted, which a preemption between the fault
   and its RDMSR could change (Windows 2000's own table has interrupt gates
   for both, as for every processor exception). */
static BOOLEAN IsKernelInterruptGate(const IDT_GATE *gate)
{
    return IsKernelGate(gate) && (gate->Access & IDT_ACCESS_TYPE_MASK) == IDT_ACCESS_INTERRUPT_GATE_32;
}

/* Point a gate at another handler, the selector and access word kept. Both
   halves are written with interrupts off: the thread is bound to the
   processor whose table it is, so nothing can take the half-written gate. */
static void SetGateHandler(IDT_GATE *gate, ULONG handler)
{
    ULONG flags;
    __asm__ __volatile__("pushfl\n\tpopl %0\n\tcli" : "=r"(flags) : : "memory");
    *(volatile USHORT *)&gate->OffsetLow = (USHORT)(handler & 0xFFFF);
    *(volatile USHORT *)&gate->OffsetHigh = (USHORT)(handler >> 16);
    __asm__ __volatile__("pushl %0\n\tpopfl" : : "r"(flags) : "memory", "cc");
}

/*----------------------------------------------------------------------------
 * Per processor: install and remove. Each runs bound to its processor.
 *--------------------------------------------------------------------------*/
/* Windows 2000's handlers as processor 0 has them; every other processor's
   must be the same (they are: the kernel copies one table to each). */
static BOOLEAN LearnWindowsHandlers(void)
{
    IDT_GATE *table = ThisProcessorsInterruptTable();
    if (!IsKernelGate(&table[IDT_VECTOR_SYSTEM_SERVICE]) || !IsKernelInterruptGate(&table[IDT_VECTOR_DEBUG]) ||
        !IsKernelGate(&table[IDT_VECTOR_INVALID_OPCODE]) ||
        !IsKernelInterruptGate(&table[IDT_VECTOR_GENERAL_PROTECTION]))
        return FALSE;
    g_windowsSystemServiceHandler = GateHandler(&table[IDT_VECTOR_SYSTEM_SERVICE]);
    g_windowsDebugTrapHandler = GateHandler(&table[IDT_VECTOR_DEBUG]);
    g_windowsInvalidOpcodeHandler = GateHandler(&table[IDT_VECTOR_INVALID_OPCODE]);
    g_windowsGeneralProtectionHandler = GateHandler(&table[IDT_VECTOR_GENERAL_PROTECTION]);
    return TRUE;
}

/* Can this processor take the entries: SYSENTER as XP wants it, nothing
   else using it, and Windows 2000's own four handlers in its table? */
static BOOLEAN ThisProcessorCanTakeFastCalls(void)
{
    IDT_GATE *table = ThisProcessorsInterruptTable();
    if (!ThisProcessorHasXpFastSystemCall()) return FALSE;
    if (ReadModelSpecificRegisterLow(MSR_SYSENTER_CS) != 0) return FALSE;     /* someone else's SYSENTER */
    return IsKernelGate(&table[IDT_VECTOR_SYSTEM_SERVICE]) &&
           GateHandler(&table[IDT_VECTOR_SYSTEM_SERVICE]) == g_windowsSystemServiceHandler &&
           IsKernelInterruptGate(&table[IDT_VECTOR_DEBUG]) &&
           GateHandler(&table[IDT_VECTOR_DEBUG]) == g_windowsDebugTrapHandler &&
           IsKernelGate(&table[IDT_VECTOR_INVALID_OPCODE]) &&
           GateHandler(&table[IDT_VECTOR_INVALID_OPCODE]) == g_windowsInvalidOpcodeHandler &&
           IsKernelInterruptGate(&table[IDT_VECTOR_GENERAL_PROTECTION]) &&
           GateHandler(&table[IDT_VECTOR_GENERAL_PROTECTION]) == g_windowsGeneralProtectionHandler;
}

/* The filters in front of the debug trap and the general-protection fault,
   then the SYSENTER registers (the filters first: a fault of SYSENTER finds
   them). */
static void InstallOnThisProcessor(void)
{
    IDT_GATE *table = ThisProcessorsInterruptTable();
    SetGateHandler(&table[IDT_VECTOR_DEBUG], (ULONG)ExnDebugTrapFilter);
    SetGateHandler(&table[IDT_VECTOR_GENERAL_PROTECTION], (ULONG)ExnGeneralProtectionFilter);
    ExnLoadSysenterRegistersHere();
}

/* SYSENTER_CS back to 0 first (SYSENTER faults from then on), the other two
   registers cleared, the two descriptors back to Windows 2000's handlers. */
static void RemoveFromThisProcessor(void)
{
    IDT_GATE *table = ThisProcessorsInterruptTable();
    WriteModelSpecificRegister(MSR_SYSENTER_CS, 0);
    WriteModelSpecificRegister(MSR_SYSENTER_EIP, 0);
    WriteModelSpecificRegister(MSR_SYSENTER_ESP, 0);
    if (GateHandler(&table[IDT_VECTOR_GENERAL_PROTECTION]) == (ULONG)ExnGeneralProtectionFilter)
        SetGateHandler(&table[IDT_VECTOR_GENERAL_PROTECTION], g_windowsGeneralProtectionHandler);
    if (GateHandler(&table[IDT_VECTOR_DEBUG]) == (ULONG)ExnDebugTrapFilter)
        SetGateHandler(&table[IDT_VECTOR_DEBUG], g_windowsDebugTrapHandler);
}

/* Run `perProcessor` on every active processor, bound to it in turn; stops
   at the first FALSE. `processors` gets the ones it ran on. */
typedef BOOLEAN (*PER_PROCESSOR_STEP)(ULONG processorNumber);

static BOOLEAN OnEveryProcessor(PER_PROCESSOR_STEP perProcessor, KAFFINITY *processors)
{
    KAFFINITY active = KeQueryActiveProcessors();
    KAFFINITY processor;
    BOOLEAN allSucceeded = TRUE;
    *processors = 0;
    for (processor = 1; processor != 0 && allSucceeded; processor <<= 1) {
        if ((active & processor) == 0) continue;
        KeSetSystemAffinityThread(processor);
        allSucceeded = perProcessor(ThisProcessorsNumber());
        if (allSucceeded) *processors |= processor;
    }
    KeRevertToUserAffinityThread();
    return allSucceeded;
}

static BOOLEAN CheckStep(ULONG processorNumber)
{
    return processorNumber < MAXIMUM_PROCESSORS && ThisProcessorCanTakeFastCalls();
}

static BOOLEAN InstallStep(ULONG processorNumber)
{
    if (g_sysenterStackTop[processorNumber] == 0) return FALSE;
    InstallOnThisProcessor();
    return TRUE;
}

static BOOLEAN RemoveStep(ULONG processorNumber)
{
    (void)processorNumber;
    RemoveFromThisProcessor();
    return TRUE;
}

static BOOLEAN ReloadStep(ULONG processorNumber)
{
    ULONG flags;
    (void)processorNumber;
    __asm__ __volatile__("pushfl\n\tpopl %0\n\tcli" : "=r"(flags) : : "memory");
    ExnLoadSysenterRegistersHere();
    __asm__ __volatile__("pushl %0\n\tpopfl" : : "r"(flags) : "memory", "cc");
    return TRUE;
}

/* Remove from the given processors only (a start that failed half-way). */
static void RemoveFromProcessors(KAFFINITY processors)
{
    KAFFINITY processor;
    for (processor = 1; processor != 0; processor <<= 1) {
        if ((processors & processor) == 0) continue;
        KeSetSystemAffinityThread(processor);
        RemoveFromThisProcessor();
    }
    KeRevertToUserAffinityThread();
}

/*----------------------------------------------------------------------------
 * The machine's ntdll: the system DLL every process has mapped, at the base
 * the kernel maps it at -- the base in its own file header (the kernel
 * refuses to start a process without it there). The driver runs in the
 * System process, which has it mapped too.
 *--------------------------------------------------------------------------*/
#define IMAGE_DOS_SIGNATURE                 0x5A4D        /* "MZ"        */
#define IMAGE_NT_SIGNATURE                  0x00004550UL  /* "PE\0\0"    */
#define IMAGE_DOS_HEADER_LFANEW             0x3C
#define IMAGE_NT_OPTIONAL_IMAGE_BASE        0x34          /* from the NT header */
#define IMAGE_NT_EXPORT_DIRECTORY           0x78          /* DataDirectory[0]   */
#define EXPORT_NUMBER_OF_NAMES              0x18
#define EXPORT_ADDRESS_OF_FUNCTIONS         0x1C
#define EXPORT_ADDRESS_OF_NAMES             0x20
#define EXPORT_ADDRESS_OF_NAME_ORDINALS     0x24
#define NTDLL_HEADER_BYTES                  0x400

static const WCHAR kNtdllPath[] = L"\\SystemRoot\\System32\\ntdll.dll";

/* The image base in ntdll's file header, 0 when it cannot be read. */
static ULONG NtdllImageBaseFromItsFile(void)
{
    UNICODE_STRING path;
    OBJECT_ATTRIBUTES attributes;
    IO_STATUS_BLOCK ioStatus;
    LONGLONG offset = 0;
    HANDLE file;
    UCHAR *header;
    ULONG imageBase = 0, ntHeader;
    NTSTATUS status;

    RtlInitUnicodeString(&path, kNtdllPath);
    attributes.Length = sizeof(attributes);
    attributes.RootDirectory = NULL;
    attributes.ObjectName = &path;
    attributes.Attributes = OBJ_CASE_INSENSITIVE | OBJ_KERNEL_HANDLE;
    attributes.SecurityDescriptor = NULL;
    attributes.SecurityQualityOfService = NULL;
    status = ZwCreateFile(&file, GENERIC_READ | SYNCHRONIZE, &attributes, &ioStatus, NULL, 0,
                          FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, FILE_OPEN,
                          FILE_SYNCHRONOUS_IO_NONALERT | FILE_NON_DIRECTORY_FILE, NULL, 0);
    if (!NT_SUCCESS(status)) return 0;
    header = (UCHAR *)ExAllocatePoolWithTag(PAGED_POOL, NTDLL_HEADER_BYTES, SYSENTER_STACK_TAG);
    if (header != NULL) {
        status = ZwReadFile(file, NULL, NULL, NULL, &ioStatus, header, NTDLL_HEADER_BYTES, &offset, NULL);
        if (NT_SUCCESS(status) && ioStatus.Information == NTDLL_HEADER_BYTES &&
            *(USHORT *)header == IMAGE_DOS_SIGNATURE) {
            ntHeader = *(ULONG *)(header + IMAGE_DOS_HEADER_LFANEW);
            if (ntHeader <= NTDLL_HEADER_BYTES - (IMAGE_NT_OPTIONAL_IMAGE_BASE + 4) &&
                *(ULONG *)(header + ntHeader) == IMAGE_NT_SIGNATURE)
                imageBase = *(ULONG *)(header + ntHeader + IMAGE_NT_OPTIONAL_IMAGE_BASE);
        }
        ExFreePool(header);
    }
    ZwClose(file);
    return imageBase;
}

static BOOLEAN NamesEqual(const UCHAR *name, const char *wanted)
{
    while (*wanted != 0) {
        if (*name != (UCHAR)*wanted) return FALSE;
        name++;
        wanted++;
    }
    return *name == 0;
}

static BOOLEAN BytesEqual(const UCHAR *bytes, const UCHAR *wanted, ULONG count)
{
    ULONG i;
    for (i = 0; i < count; i++)
        if (bytes[i] != wanted[i]) return FALSE;
    return TRUE;
}

/* Is ntdll mapped in the current process at `base` yet? The kernel maps the
   system DLL into the System process (PsLocateSystemDll) only after its
   boot drivers have started, so at boot DriverEntry finds nothing there. */
static BOOLEAN NtdllMappedHere(ULONG base)
{
    BOOLEAN mapped = FALSE;
    if (base == 0 || base >= 0x80000000UL) return FALSE;
    __try {
        mapped = *(const volatile USHORT *)base == IMAGE_DOS_SIGNATURE;
    } __except (1 /* EXCEPTION_EXECUTE_HANDLER */) {
        mapped = FALSE;
    }
    return mapped;
}

/* The three entry points in the mapped ntdll, each checked to be XP's code.
   The mapped image is read under an exception handler: it is the current
   process's view of the system DLL's section (every process maps the same
   one at the same base), paged in on access. */
static BOOLEAN FindNtdllSystemCallEntries(ULONG base)
{
    ULONG fastCall = 0, fastCallReturn = 0, interruptCall = 0;
    BOOLEAN found = FALSE;
    if (base == 0 || base >= 0x80000000UL) return FALSE;
    __try {
        const UCHAR *image = (const UCHAR *)base;
        ULONG ntHeader, exportRva, exportSize, nameCount, functions, names, ordinals, i;
        if (*(const USHORT *)image != IMAGE_DOS_SIGNATURE) __leave;
        ntHeader = *(const ULONG *)(image + IMAGE_DOS_HEADER_LFANEW);
        if (ntHeader > 0x1000 || *(const ULONG *)(image + ntHeader) != IMAGE_NT_SIGNATURE) __leave;
        if (*(const ULONG *)(image + ntHeader + IMAGE_NT_OPTIONAL_IMAGE_BASE) != base) __leave;
        exportRva = *(const ULONG *)(image + ntHeader + IMAGE_NT_EXPORT_DIRECTORY);
        exportSize = *(const ULONG *)(image + ntHeader + IMAGE_NT_EXPORT_DIRECTORY + 4);
        if (exportRva == 0 || exportSize == 0) __leave;
        nameCount = *(const ULONG *)(image + exportRva + EXPORT_NUMBER_OF_NAMES);
        functions = *(const ULONG *)(image + exportRva + EXPORT_ADDRESS_OF_FUNCTIONS);
        names = *(const ULONG *)(image + exportRva + EXPORT_ADDRESS_OF_NAMES);
        ordinals = *(const ULONG *)(image + exportRva + EXPORT_ADDRESS_OF_NAME_ORDINALS);
        for (i = 0; i < nameCount; i++) {
            const UCHAR *name = image + *(const ULONG *)(image + names + 4 * i);
            ULONG functionRva = *(const ULONG *)(image + functions + 4 * *(const USHORT *)(image + ordinals + 2 * i));
            ULONG *target = NULL;
            if (NamesEqual(name, "KiFastSystemCall")) target = &fastCall;
            else if (NamesEqual(name, "KiFastSystemCallRet")) target = &fastCallReturn;
            else if (NamesEqual(name, "KiIntSystemCall")) target = &interruptCall;
            if (target == NULL) continue;
            if (functionRva >= exportRva && functionRva < exportRva + exportSize) __leave;   /* a forwarder */
            *target = base + functionRva;
        }
        if (fastCall == 0 || fastCallReturn == 0 || interruptCall == 0) __leave;
        if (!BytesEqual((const UCHAR *)fastCall, kXpFastSystemCall, sizeof(kXpFastSystemCall)) ||
            !BytesEqual((const UCHAR *)fastCallReturn, kXpFastSystemCallRet, sizeof(kXpFastSystemCallRet)) ||
            !BytesEqual((const UCHAR *)interruptCall, kXpIntSystemCall, sizeof(kXpIntSystemCall)))
            __leave;
        found = TRUE;
    } __except (1 /* EXCEPTION_EXECUTE_HANDLER */) {
        found = FALSE;
    }
    if (found) {
        g_ntdllFastSystemCall = fastCall;
        g_ntdllFastSystemCallReturn = fastCallReturn;
        g_ntdllInterruptSystemCall = interruptCall;
    }
    return found;
}

static volatile ULONG *SharedDataWord(ULONG offset)
{
    return (volatile ULONG *)(KERNEL_SHARED_USER_DATA + offset);
}

/* `*target` = value with a locked exchange (a full barrier: what was written
   before is visible to other processors first); returns the old value. */
static LONG ExchangeLong(volatile LONG *target, LONG value)
{
    __asm__ __volatile__("xchgl %0, %1" : "+r"(value), "+m"(*target) : : "memory");
    return value;
}

/* TRUE for the first caller only: two processes may be created at once on
   different processors, and the unload takes the turn too, so that no setup
   starts once it has begun. */
static BOOLEAN TakeSetUpTurn(void)
{
    return ExchangeLong(&g_setUpTaken, 1) == 0;
}

/* The installed flag: the general-protection filter on another processor
   reads it. */
static void SetFastSystemCallsInstalled(LONG value)
{
    ExchangeLong(&g_fastSystemCallsInstalled, value);
}

/*----------------------------------------------------------------------------
 * Sleep states: the registers again once the machine is back in S0 (XP's
 * KeRestoreProcessorSpecificFeatures; a SYSENTER before this callback finds
 * the general-protection filter).
 *--------------------------------------------------------------------------*/
static void __stdcall PowerStateChanged(PVOID context, PVOID argument1, PVOID argument2)
{
    KAFFINITY processors;
    (void)context;
    if ((ULONG)argument1 == POWER_STATE_CALLBACK_SYSTEM_STATE && (ULONG)argument2 == POWER_STATE_BACK_IN_S0 &&
        g_fastSystemCallsInstalled != 0)
        OnEveryProcessor(ReloadStep, &processors);
}

static void RegisterForPowerStates(void)
{
    static const WCHAR callbackName[] = L"\\Callback\\PowerState";
    UNICODE_STRING name;
    OBJECT_ATTRIBUTES attributes;
    RtlInitUnicodeString(&name, callbackName);
    attributes.Length = sizeof(attributes);
    attributes.RootDirectory = NULL;
    attributes.ObjectName = &name;
    attributes.Attributes = OBJ_CASE_INSENSITIVE;
    attributes.SecurityDescriptor = NULL;
    attributes.SecurityQualityOfService = NULL;
    if (!NT_SUCCESS(ExCreateCallback(&g_powerStateCallbackObject, &attributes, FALSE, TRUE))) {
        g_powerStateCallbackObject = NULL;
        return;
    }
    g_powerStateCallbackRegistration = ExRegisterCallback(g_powerStateCallbackObject, PowerStateChanged, NULL);
}

static void UnregisterForPowerStates(void)
{
    if (g_powerStateCallbackRegistration != NULL) ExUnregisterCallback(g_powerStateCallbackRegistration);
    if (g_powerStateCallbackObject != NULL) ObfDereferenceObject(g_powerStateCallbackObject);
    g_powerStateCallbackRegistration = NULL;
    g_powerStateCallbackObject = NULL;
}

/*----------------------------------------------------------------------------
 * Start and stop (DriverEntry, the unload routine: PASSIVE_LEVEL).
 *--------------------------------------------------------------------------*/
static void FreeSysenterStacks(void)
{
    ULONG i;
    for (i = 0; i < MAXIMUM_PROCESSORS; i++) {
        if (g_sysenterStack[i] != NULL) ExFreePool(g_sysenterStack[i]);
        g_sysenterStack[i] = NULL;
        g_sysenterStackTop[i] = 0;
    }
}

/* A stack for each active processor, by its number -- which is its bit in
   the active processor mask -- as the entries index them. */
static BOOLEAN AllocateSysenterStacks(void)
{
    KAFFINITY active = KeQueryActiveProcessors();
    ULONG i;
    for (i = 0; i < MAXIMUM_PROCESSORS; i++) {
        if ((active & ((KAFFINITY)1 << i)) == 0) continue;
        g_sysenterStack[i] = ExAllocatePoolWithTag(NONPAGED_POOL, SYSENTER_STACK_BYTES, SYSENTER_STACK_TAG);
        if (g_sysenterStack[i] == NULL) { FreeSysenterStacks(); return FALSE; }
        g_sysenterStackTop[i] = (ULONG)g_sysenterStack[i] + SYSENTER_STACK_BYTES;
    }
    return TRUE;
}

/* Everything, once ntdll is mapped: the processors, then SharedUserData's
   two words -- SystemCallReturn before SystemCall, which makes programs use
   it. Runs once (the driver's start, or the first process creation). */
static void SetUpSystemCalls(void)
{
    KAFFINITY processors;
    BOOLEAN processorsTakeFastCalls;

    /* Windows 2000 leaves both words 0; anything else is someone else's. */
    if (*SharedDataWord(SHARED_DATA_SYSTEM_CALL) != 0 || *SharedDataWord(SHARED_DATA_SYSTEM_CALL_RETURN) != 0)
        return;
    if (!FindNtdllSystemCallEntries(g_ntdllBase)) return; /* ntdll without XP's entries: Windows 2000's way */

    /* Windows 2000's handlers from processor 0's table; every processor
       checked (SYSENTER as XP wants it, nobody else's SYSENTER, the same four
       handlers), given its stack and its entries. */
    KeSetSystemAffinityThread(1);
    processorsTakeFastCalls = LearnWindowsHandlers();
    KeRevertToUserAffinityThread();
    processorsTakeFastCalls = processorsTakeFastCalls && OnEveryProcessor(CheckStep, &processors) &&
                              AllocateSysenterStacks();
    if (processorsTakeFastCalls && !OnEveryProcessor(InstallStep, &processors)) {
        RemoveFromProcessors(processors);
        FreeSysenterStacks();
        processorsTakeFastCalls = FALSE;
    }

    *SharedDataWord(SHARED_DATA_SYSTEM_CALL_RETURN) = g_ntdllFastSystemCallReturn;
    g_sharedDataPointersSet = TRUE;
    if (!processorsTakeFastCalls) {
        *SharedDataWord(SHARED_DATA_SYSTEM_CALL) = g_ntdllInterruptSystemCall;   /* XP without SYSENTER */
        return;
    }
    ExnKeepLoadedUntilRestart();                            /* see STOPPING */
    SetFastSystemCallsInstalled(1);
    RegisterForPowerStates();
    *SharedDataWord(SHARED_DATA_SYSTEM_CALL) = g_ntdllFastSystemCall;        /* XP: every process enters with SYSENTER */
}

static void RunSetUp(void)
{
    SetUpSystemCalls();
    ExchangeLong(&g_setUpFinished, 1);
}

/* ntdll's base (read once) and whether the current process has it mapped
   there yet. */
static BOOLEAN NtdllReadyHere(void)
{
    if (g_ntdllBase == 0) g_ntdllBase = NtdllImageBaseFromItsFile();
    return NtdllMappedHere(g_ntdllBase);
}

static void UnregisterProcessCreated(void);

/* PsSetCreateProcessNotifyRoutine's callback, at PASSIVE_LEVEL in the thread
   that creates the process. At boot the first process, smss, is created by
   the kernel's initialisation thread after it has mapped ntdll into the
   System process, and before smss runs a single instruction: the setup
   runs then, once, and the callback takes itself away (it does nothing for
   later creations). Windows 2000 keeps the callbacks in an array of eight
   it walks without a lock (PsSetCreateProcessNotifyRoutine and its two
   callers, 5.0.2195.6717 read with Ghidra), so one may remove itself. */
static void __stdcall ProcessCreated(HANDLE parentProcessId, HANDLE processId, BOOLEAN create)
{
    (void)parentProcessId;
    (void)processId;
    if (!create || g_setUpTaken != 0) return;
    if (!NtdllReadyHere()) return;                          /* not yet: a later creation looks again */
    if (!TakeSetUpTurn()) return;
    RunSetUp();
    UnregisterProcessCreated();
}

static void UnregisterProcessCreated(void)
{
    if (ExchangeLong(&g_processNotifyRegistered, 0) != 0) PsSetCreateProcessNotifyRoutine(ProcessCreated, TRUE);
}

/* DriverEntry. Started by the system at boot the driver finds no ntdll in
   the System process yet (see WHAT THIS FILE DOES) and leaves the setup to
   the first process creation; started later (by the installer) it sets up
   at once. */
void ExnStartFastSystemCalls(void)
{
    ULONG majorVersion = 0, minorVersion = 0;
    PsGetVersion(&majorVersion, &minorVersion, NULL, NULL);
    if (majorVersion != WINDOWS_2000_MAJOR_VERSION || minorVersion != WINDOWS_2000_MINOR_VERSION) return;
    if (NtdllReadyHere()) {
        if (TakeSetUpTurn()) RunSetUp();
        return;
    }
    /* The flag first: the callback may run -- and take itself away -- as
       soon as it is registered. Windows 2000 keeps eight such callbacks; with
       none free the machine keeps Windows 2000's way. */
    ExchangeLong(&g_processNotifyRegistered, 1);
    if (!NT_SUCCESS(PsSetCreateProcessNotifyRoutine(ProcessCreated, FALSE)))
        ExchangeLong(&g_processNotifyRegistered, 0);
}

/* The unload routine -- reached only while the entries are not in service
   (see STOPPING). */
void ExnStopFastSystemCalls(void)
{
    KAFFINITY processors;
    LONGLONG retirementDelay = FAST_CALL_RETIREMENT_DELAY;
    LONGLONG pollInterval = SETUP_FINISHED_POLL_INTERVAL;
    LONGLONG callbackLeaveDelay = CALLBACK_LEAVE_DELAY;

    /* No setup starts from now on; one a process creation started finishes
       first. */
    if (!TakeSetUpTurn())
        while (g_setUpFinished == 0) KeDelayExecutionThread(KERNEL_MODE, FALSE, &pollInterval);
    if (g_processNotifyRegistered != 0) {
        UnregisterProcessCreated();
        KeDelayExecutionThread(KERNEL_MODE, FALSE, &callbackLeaveDelay);
    }
    if (g_fastSystemCallsInstalled == 0) return;            /* SharedUserData keeps XP's values (see STOPPING) */

    /* The entries are installed although the driver was to stay: retire them. */
    *SharedDataWord(SHARED_DATA_SYSTEM_CALL) = g_ntdllInterruptSystemCall;
    KeDelayExecutionThread(KERNEL_MODE, FALSE, &retirementDelay);
    SetFastSystemCallsInstalled(0);
    UnregisterForPowerStates();
    OnEveryProcessor(RemoveStep, &processors);
    FreeSysenterStacks();
}
