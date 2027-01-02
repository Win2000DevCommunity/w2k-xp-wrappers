/*============================================================================
 * exntos.c -- ExNtos.sys, ExWrapper's kernel-mode part: what Windows XP's
 *             kernel does for every program that Windows 2000's kernel never
 *             does, and that no user-mode code can do in its place.
 *
 * A boot-start kernel driver (service "ExNtos", SERVICE_KERNEL_DRIVER,
 * SERVICE_BOOT_START, load order group "System Reserved"): the OS loader
 * loads it with the boot drivers and the kernel starts it first among them,
 * before the session manager starts the first user-mode program -- so every
 * program sees what it sets from its first instruction, as on Windows XP,
 * where the kernel sets the same things while it starts -- and before the
 * kernel loads any driver image itself, so every driver built for Windows XP
 * finds Windows XP's kernel names (see BOOT START). The installer also
 * starts it at once, so a running machine gets it without a restart;
 * stopping it (the uninstaller does) puts back exactly what it changed --
 * except once Windows XP's fast system calls or kernel names are in service:
 * they stay until the restart, as XP's kernel keeps them, and the driver with
 * them (exntos_fastcall.c, STOPPING; the uninstaller then disables the
 * service).
 *
 * BOOT START
 * ----------
 * The kernel binds a driver's imports when it loads the driver, so Windows
 * XP's names must be in its tables before the first driver built for
 * Windows XP is loaded. The kernel loads driver images itself only once its
 * boot drivers have started -- the boot drivers come from the OS loader,
 * which binds them against the kernel's file -- and then first the Plug and
 * Play drivers of the devices found so far, class filters among them (a
 * keyboard class filter built for Windows XP that does not load leaves the
 * keyboard without its stack), then the system-start drivers group by group.
 * A boot driver is the one place that comes before all of them.
 *
 * DriverEntry runs before the boot volume can be read: the disk drivers and
 * the boot file system are boot drivers started after this one, and the
 * kernel links the boot volume's name (the ARC names behind \SystemRoot)
 * only after its boot drivers and their reinitialization routines. So
 * DriverEntry does everything memory alone allows -- it publishes every
 * name -- and what needs a file is done later:
 *   * the service numbers in ntdll.dll, which ZwQueryInformationThread,
 *     PsGetContextThread / PsSetContextThread and the registry callbacks
 *     need, are read on first need (exntos_services.c) -- by the first
 *     caller, always a driver the kernel loaded once the boot volume was
 *     there;
 *   * ks.sys's name is added to ks.sys's table when the kernel loads it
 *     (exntos_exports.c, a load-image notification routine);
 *   * the boot drivers built for Windows XP that the OS loader left out are
 *     started from the driver's reinitialization routine
 *     (ExnFinishStartWithSystemFiles below): the kernel calls it once its
 *     system-start drivers are in -- the first time it calls a boot driver
 *     back with the boot volume there -- or, when the driver is started
 *     later, right after DriverEntry.
 *
 * PROCESSOR FEATURES (DEFERRED_LOWLEVEL.md, A9)
 * -------------------------------------------
 * KUSER_SHARED_DATA.ProcessorFeatures[] -- read-only at 0x7FFE0274 in every
 * process, writable by the kernel at 0xFFDF0274 -- is what
 * IsProcessorFeaturePresent answers from. Windows XP SP3's KiInitializeKernel
 * (ntoskrnl 5.1.2600.5512, reverse-engineered with its symbols) fills it from
 * KeFeatureBits, the processor's CPUID features as the kernel enabled them:
 *
 *     [2]  PF_COMPARE_EXCHANGE_DOUBLE        KF_CMPXCHG8B
 *     [3]  PF_MMX_INSTRUCTIONS_AVAILABLE     KF_MMX
 *     [6]  PF_XMMI_INSTRUCTIONS_AVAILABLE    KF_FXSR and KF_XMMI   (SSE)
 *     [7]  PF_3DNOW_INSTRUCTIONS_AVAILABLE   KF_3DNOW
 *     [8]  PF_RDTSC_INSTRUCTION_AVAILABLE    KF_RDTSC
 *     [10] PF_XMMI64_INSTRUCTIONS_AVAILABLE  KF_FXSR and KF_XMMI64 (SSE2)
 *
 * and KiInitMachineDependent takes MMX, FXSR, SSE and SSE2 away again when
 * there is no floating-point unit. Windows 2000's kernel (5.0.2195.7045) sets
 * entries 2, 3, 6, 7 and 8 the same way, but it has no KF_XMMI64 -- its
 * KiGetFeatureBits never looks at CPUID's SSE2 bit -- and so it never sets
 * entry 10. On every SSE2 processor IsProcessorFeaturePresent(10) is FALSE on
 * Windows 2000 and TRUE on Windows XP; programs built with Visual C++ 2015 or
 * later (the C runtime's __isa_available), Mypal among them, choose their
 * SSE2 code from it.
 *
 * Windows 2000 itself runs SSE2 code correctly: SSE2 uses the same XMM
 * registers as SSE, which Windows 2000 saves and restores with FXSAVE /
 * FXRSTOR on every switch once it has enabled FXSR (CR4.OSFXSR) -- what
 * Windows XP's KF_FXSR means, and what Windows 2000 does exactly when it
 * decided FXSR, a floating-point unit included. So this driver sets entry 10
 * by Windows XP's rule, read from the processors themselves: on every active
 * processor CR4.OSFXSR (Windows 2000's own FXSR decision) and CPUID's SSE2
 * bit (what XP's KF_XMMI64 is made of). Unloaded, it puts the entry back as
 * it found it.
 *
 * Entries Windows XP SP3 does not set either (SSE3, entry 13, came later) are
 * left alone, as are those Windows 2000 already sets.
 *
 * FAST SYSTEM CALLS (DEFERRED_LOWLEVEL.md, A10)
 * ---------------------------------------------
 * Windows XP's SYSENTER path into the kernel, on every processor that has it
 * (exntos_fastcall.c): the processor's SYSENTER registers, an entry that
 * builds the frame Windows 2000's own KiSystemService starts from, XP's
 * single-step and virtual-8086 cases, the registers loaded again after a
 * sleep state, and SharedUserData's SystemCall / SystemCallReturn pointing at
 * the machine's ntdll!KiFastSystemCall / KiFastSystemCallRet.
 *
 * SYSTEM INFORMATION (DEFERRED_LOWLEVEL.md, A8, A12 and A13)
 * ----------------------------------------------------------
 * Windows XP's NtQuerySystemInformation answers that need the kernel, through
 * the device \Device\ExNtos (exntos_procinfo.c): for processes,
 * SystemProcessInformation (class 5) as XP gives it -- the size its answer
 * needs when the caller's buffer is too small, every image name whole
 * (exntos_imagename.c) -- and SystemExtendedProcessInformation (class 57);
 * for handles, SystemExtendedHandleInformation (class 64,
 * exntos_handleinfo.c).
 *
 * RAW MOUSE INPUT (include/expointer.h)
 * -------------------------------------
 * The records the mouse class driver gives win32k -- the counts each mouse
 * sent, before the pointer speed and in no way tied to the cursor --, copied
 * for the programs that registered for Windows XP's raw input, through the
 * same device (exntos_pointer.c). The mouse stacks are left alone until the
 * first such program asks.
 *
 * A NOTEBOOK'S PANEL
 * ------------------
 * Windows XP's device \\.\LCD, with which a program sees and sets how bright
 * the panel is, and the panel at the level that belongs to the power the
 * machine runs on (exntos_brightness.c).
 *
 * IDE DRIVES THAT ARE NOT THERE
 * -----------------------------
 * Windows 2000's atapi.sys waits about five seconds per IDE channel for a
 * second drive that is not there, at every start; Windows XP's remembers that
 * nothing was there and waits one. The driver is given Windows XP's search,
 * in memory, before it runs (exntos_idesearch.c).
 *
 * DEVICE CONTROL CODES
 * --------------------
 * What a program built for Windows XP asks a disk, a volume or another device
 * with DeviceIoControl and Windows 2000's driver does not know: answered here,
 * in the driver's place, from what Windows 2000's own drivers say
 * (exntos_ctlcodes.c).
 *
 * THE SHARED POINTER COOKIE (DEFERRED_LOWLEVEL.md, A17)
 * ----------------------------------------------------
 * KUSER_SHARED_DATA.Cookie (0x7FFE0330), the cookie of ntdll's
 * RtlEncodeSystemPointer that is the same in every process -- what lets
 * Windows Vista's kernel32 decode another process's application-recovery
 * callback -- set once, at load, as Windows XP SP2's and Vista's kernels set
 * it (exntos_cookie.c). It stays set when the driver stops.
 *
 * WINDOWS XP'S KERNEL EXPORTS (DEFERRED_LOWLEVEL.md, A19 and A21)
 * ---------------------------------------------------------------
 * The names Windows XP's kernel, HAL and kernel-streaming library export and
 * Windows 2000's do not, as far as the drivers built for Windows XP that
 * ExWrapper serves need them -- Windows XP's http.sys (push locks, in-stack
 * queued spin locks, KeFlushQueuedDpcs, the IPv4 / IPv6 text routines, the
 * kernel-mode WMI consumer, ...) and Kaspersky Anti-Virus's drivers (the AVL
 * tables, run-down protection, RtlGetVersion, the process and thread
 * accessors, thread contexts, the registry callbacks, ...) -- each with
 * Windows XP's code or behaviour, published in the running modules' own
 * export tables (exntos_exports.c), which the kernel's loader binds drivers
 * against. Once published they stay, with the driver, until the restart.
 *
 * BUILD
 * -----
 * build/build.sh: clang for i686 with no MMX/SSE code generation (kernel code
 * must not touch the FPU state it does not own) and with the kernel's
 * structured exception handling (-fasync-exceptions: __try / __except through
 * ntoskrnl's _except_handler3, for the caller's buffers), linked with
 * lld-link /driver against build/ntoskrnl.lib (the kernel exports the driver
 * uses).
 *============================================================================*/
#include "exntos.h"
#include "exntos_brightness.h"

/*----------------------------------------------------------------------------
 * The kernel's view of KUSER_SHARED_DATA and the entry this driver keeps.
 *--------------------------------------------------------------------------*/
#define KERNEL_SHARED_USER_DATA             0xFFDF0000UL  /* KI_USER_SHARED_DATA    */
#define SHARED_DATA_PROCESSOR_FEATURES      0x274         /* ProcessorFeatures[64]  */
#define PF_XMMI64_INSTRUCTIONS_AVAILABLE    10

/* What the processor and Windows 2000 tell. */
#define EFLAGS_ID                           0x00200000UL  /* toggles where CPUID exists */
#define CPUID_VENDOR_LEAF                   0             /* EAX: the highest leaf     */
#define CPUID_FEATURES_LEAF                 1
#define CPUID_EDX_FXSR                      0x01000000UL  /* bit 24                  */
#define CPUID_EDX_SSE2                      0x04000000UL  /* bit 26                  */

/* What DriverEntry changed, for the unload to put back. */
static BOOLEAN g_xmmi64EntryChanged;
static UCHAR   g_xmmi64EntryOriginal;

static volatile UCHAR *ProcessorFeatureEntry(ULONG feature)
{
    return (volatile UCHAR *)(KERNEL_SHARED_USER_DATA + SHARED_DATA_PROCESSOR_FEATURES + feature);
}

/* Can this processor run CPUID? (EFLAGS.ID can be toggled.) A 486 without
   it has no SSE2 -- and possibly no CR4 to read either. */
static BOOLEAN ProcessorHasCpuid(void)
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

static ULONG Cpuid(ULONG leaf, ULONG *edx)
{
    ULONG eax = leaf, ebx, ecx = 0, edxValue;
    __asm__ __volatile__("cpuid" : "+a"(eax), "=b"(ebx), "+c"(ecx), "=d"(edxValue));
    (void)ebx;
    if (edx != 0) *edx = edxValue;
    return eax;
}

/* Does the processor this thread runs on meet Windows XP's rule for SSE2:
   CPUID's FXSR and SSE2 bits, and FXSR enabled by the kernel (CR4.OSFXSR,
   which Windows 2000 never sets without a floating-point unit)? Asked in
   that order: CPUID only where it exists, CR4 only on a processor with FXSR
   (every one of them has CR4). */
static BOOLEAN ThisProcessorHasXpSse2(void)
{
    ULONG features;
    if (!ProcessorHasCpuid() || Cpuid(CPUID_VENDOR_LEAF, 0) < CPUID_FEATURES_LEAF) return FALSE;
    Cpuid(CPUID_FEATURES_LEAF, &features);
    if ((features & CPUID_EDX_FXSR) == 0 || (features & CPUID_EDX_SSE2) == 0) return FALSE;
    return (ExnReadCr4() & CR4_OSFXSR) != 0;
}

/* Windows XP's PF_XMMI64_INSTRUCTIONS_AVAILABLE, decided on every active
   processor (Windows XP requires the processors of a machine to agree; a
   machine whose processors differ gets the entry only if all have SSE2). */
static BOOLEAN AllProcessorsHaveXpSse2(void)
{
    KAFFINITY active = KeQueryActiveProcessors();
    KAFFINITY processor;
    BOOLEAN all = TRUE;
    for (processor = 1; processor != 0 && all; processor <<= 1) {
        if ((active & processor) == 0) continue;
        KeSetSystemAffinityThread(processor);         /* run on that processor */
        all = ThisProcessorHasXpSse2();
    }
    KeRevertToUserAffinityThread();
    return all;
}

static void ApplyProcessorFeatures(void)
{
    volatile UCHAR *entry = ProcessorFeatureEntry(PF_XMMI64_INSTRUCTIONS_AVAILABLE);
    if (*entry == 0 && AllProcessorsHaveXpSse2()) {
        g_xmmi64EntryOriginal = *entry;
        *entry = 1;
        g_xmmi64EntryChanged = TRUE;
    }
}

static void RestoreProcessorFeatures(void)
{
    if (g_xmmi64EntryChanged) {
        *ProcessorFeatureEntry(PF_XMMI64_INSTRUCTIONS_AVAILABLE) = g_xmmi64EntryOriginal;
        g_xmmi64EntryChanged = FALSE;
    }
}

/*----------------------------------------------------------------------------
 * Load and unload.
 *--------------------------------------------------------------------------*/
static PVOID g_driverObject;            /* this driver's DRIVER_OBJECT */

static void __stdcall ExnUnload(PVOID driverObject)
{
    (void)driverObject;
    ExnStopFastSystemCalls();
    ExnStopMachineWmi();
    ExnStopPanelDevice();
    ExnStopInformationDevice();
    ExnStopBugCheckReasonCallbacks();
    RestoreProcessorFeatures();
}

/* The I/O manager stops a driver only through its unload routine (a stop
   request for a driver without one fails: STATUS_INVALID_DEVICE_REQUEST, which
   the service control manager reports as ERROR_INVALID_SERVICE_CONTROL). */
void ExnKeepLoadedUntilRestart(void)
{
    PVOID volatile *unloadRoutine;
    if (g_driverObject == NULL) return;
    unloadRoutine = (PVOID volatile *)((UCHAR *)g_driverObject + DRIVER_OBJECT_DRIVER_UNLOAD);
    *unloadRoutine = NULL;
}

/*----------------------------------------------------------------------------
 * The driver's reinitialization routine: what needs the system's files and
 * may be done ahead of need (see BOOT START). The kernel calls it with the
 * boot volume there: at boot once the system-start drivers are in (the
 * first call back to a boot driver after the boot volume's name is linked),
 * when the driver is started later right after DriverEntry.
 *--------------------------------------------------------------------------*/
static void __stdcall ExnFinishStartWithSystemFiles(PVOID driverObject, PVOID context, ULONG count)
{
    (void)context;
    (void)count;
    ExnEnsureSystemServicesKnown();         /* ntdll's service numbers, if no caller needed them yet */
    ExnEnsureThreadContextRoutines();       /* so that a first call at APC_LEVEL finds them too */
    ExnStartDeviceRestartRule();            /* XP's rule: a device that failed can be started again */
    ExnStartXpBootDrivers();                /* the boot drivers built for Windows XP the loader left out */
    ExnServeControlCodes();                 /* Windows XP's device control codes for Windows 2000's drivers */
    ExnStartMachineWmi(driverObject);       /* what the firmware says about the machine, for WMI */
}

NTSTATUS __stdcall DriverEntry(PVOID driverObject, PVOID registryPath)
{
    (void)registryPath;
    g_driverObject = driverObject;
    /* The unload routine first: the fast system calls may take it away again. */
    *(PVOID *)((UCHAR *)driverObject + DRIVER_OBJECT_DRIVER_UNLOAD) = (PVOID)ExnUnload;
    ExnInitializeSystemCookie();            /* before the first user-mode program */
    ExnLoadDebugFilter();                   /* Windows XP's debug-print filter, from the registry */
    ExnStartMemoryConditionEvents();        /* \KernelObjects\{Low,High}MemoryCondition, before any
                                               demand-start driver (http.sys) or program looks */
    ApplyProcessorFeatures();
    /* Windows XP's kernel exports for drivers built for Windows XP: what
       their routines need that memory can tell, then every name (see BOOT
       START: the kernel loads no driver image before this returns). */
    ExnLearnLargestCacheLine();
    ExnLearnSpinLockFlavours();
    ExnStartWmiConsumer();
    ExnLearnTraceLogger();                  /* Windows 2000's trace logger, read from its code */
    ExnStartEventLogger();                  /* XP's process, thread and image events for WMI */
    ExnLearnServicePackVersion();           /* RtlGetVersion's service pack */
    ExnExtendSeExports();                   /* SeExports with XP's accounts Local and Network Service */
    ExnStartProcessAccessors();             /* the layout, notify arrays and token type they need */
    ExnStartSystemServices();               /* ntdll's service numbers: read on first need */
    ExnStartRegistryCallbacks();            /* the key type and the service table, checked */
    ExnStartThreadContexts();               /* KTHREAD.TrapFrame, checked */
    ExnStartXpIoRoutines();                 /* the error log's count and lock, read from the kernel */
    ExnStartXpStartIo();                    /* Windows 2000's StartIo routines, for XP's attributes */
    ExnStartBugCheckReasonCallbacks();      /* XP's reason callbacks, called from Windows 2000's bug check */
    ExnStartCacheMdlAbort();                /* the cache manager's lazy-writer list, read from its code */
    ExnStartProcessorCounts();              /* the processor's time counters, checked */
    ExnStartXpWmiProviders();               /* XP's WMI callback contract */
    ExnStartXpDriverLoadRule();             /* XP's rule: a Plug and Play driver started before its devices stays */
    ExnStartXpDriverUnloadRule();           /* XP's rule: such a driver is not stopped */
    ExnStartShortNameRule();                /* XP's FileShortNameInformation (SetFileShortName) */
    ExnPrepareLateUnload();                 /* XP's NtUnloadKeyEx: nothing until a program asks */
    ExnPrepareServedDrivers();              /* XP's control codes and USB identifiers: before a driver is loaded */
    ExnPublishKernelExports();              /* every name; the libraries' when the kernel loads
                                               them -- and, from its load-image notification,
                                               the binding of every later driver built for XP */
    ExnBindLoadedXpDrivers();               /* the drivers built for Windows XP loaded so far, and
                                               Windows 2000's atapi.sys, which has not run yet */
    ExnStartPointerInput(driverObject);     /* Windows XP's raw mouse input: nothing until a program asks */
    ExnStartInformationDevice(driverObject);
    ExnStartPanelDevice(driverObject);      /* \\.\LCD, a notebook's panel */
    ExnStartXpQueryServices();              /* XP's information classes for the kernel's own callers too */
    ExnStartKnownDllRule();                 /* XP's rule: a process's activation contexts before \KnownDlls */
    ExnStartFastSystemCalls();
    IoRegisterDriverReinitialization(driverObject, ExnFinishStartWithSystemFiles, NULL);
    return STATUS_SUCCESS;
}
