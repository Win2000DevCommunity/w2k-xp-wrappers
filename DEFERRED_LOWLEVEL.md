# ExWrapper — functions deferred to a low-level foundation

These are the Windows XP/2003 functions that **cannot be built purely on top of
what Windows 2000 already exports**, because the primitive they ultimately rest
on is itself missing from Windows 2000. They are *not* stubbed and *not*
abandoned — they are sequenced for later, once their foundation is implemented.
The easy, self-contained functions are being implemented first (see `README.md`);
this file is the backlog of what needs a foundation built under it.

Each group names the missing foundation, then the functions that sit on it.

---

## A. Needs a KERNEL-MODE foundation (a new NT system service or kernel object)

These require a Windows 2000 kernel-side component — a small driver/subsystem
shim that adds the missing system service or kernel object. This is the "low
kernel" layer to build from its base.

### A1. Keyed events -- DONE (implemented in USER mode; validated W2K == XP)
`ntdll`: NtCreateKeyedEvent, NtOpenKeyedEvent, NtReleaseKeyedEvent,
NtWaitForKeyedEvent (and the Zw* aliases). Implemented in
`modules/exntdll/exntdll_keyedevent.c`.

This was originally filed here as needing a **kernel-mode** foundation (a
keyed-event object type in the W2K kernel). Building it exposed that a kernel
driver would in fact be the WRONG layer: a binary that imports
`NtWaitForKeyedEvent` **by name** binds to the shim's user-mode export, which
runs in user mode -- a kernel object would never be reached by that import. The
primitive's contract is a keyed *rendezvous* (a waiter and a releaser pair up by
an arbitrary Key value; whichever side arrives first blocks for the other), and
that contract is honoured exactly on Windows 2000's own user-mode primitives:
a per-keyed-event spinlock guarding two FIFO wait queues (waiters, releasers),
and one auto-reset park event per thread cached in TLS. Threads genuinely block
and genuinely pair -- nothing is stubbed. The subtle correctness is the
timeout/APC wake race, resolved with the invariant "a wait block is paired iff
it is no longer on its queue", decided under the lock, with the auto-reset park
event absorbing the single wakeup regardless of ordering.

Confirmed against the native XP oracle by comptest's `keyed-event` check
(wait-then-release rendezvous; release-blocks-until-wait; no-counterpart
STATUS_TIMEOUT; low-bit key -> STATUS_INVALID_PARAMETER_1; and a NULL handle ->
STATUS_INVALID_HANDLE). That last point is an XP-faithful detail the comparative
harness caught: the "NULL handle means the single global keyed event"
convenience is a Windows **Vista** addition, so on XP (and therefore in the
shim) NULL is simply an invalid handle. Out of scope (documented, not stubbed):
cross-process sharing of a *named* keyed event, which no XP-targeted application
uses and which alone would require a real kernel object. Lesson: a gap filed
under "needs a kernel foundation" can be not just solvable but *best* solved in
user mode, because by-name imports resolve there. (Windows Vista's SRW locks,
condition variables and one-time initialization park on the same engine, through
the process's own keyed event -- A16.)

### A2. Debug objects (the XP-era debugging subsystem) -- the remote break-in DONE (2026-12-21); the debug object OPEN
`ntdll`: NtCreateDebugObject, NtDebugActiveProcess, NtDebugContinue,
NtRemoveProcessDebug, NtSetInformationDebugObject, NtWaitForDebugEvent,
DbgUiConnectToDbg-family (DbgUiDebugActiveProcess, DbgUiGetThreadDebugObject,
DbgUiSetThreadDebugObject, DbgUiStopDebugging, DbgUiConvertStateChangeStructure).
`kernel32`: DebugActiveProcessStop, DebugSetProcessKillOnExit
(these wrap the above). Git for Windows 2.10's ldd.exe imports DebugSetProcessKillOnExit
(the import audit).
Foundation: the debug-object kernel service. (W2K has the older
DbgkCreateThread-based debugging, so a translation layer is feasible.)

**The remote break-in needs no debug object, and is DONE** (kernel32's DebugBreakProcess, ntdll's
DbgUiIssueRemoteBreakin and DbgUiRemoteBreakin). Windows XP SP3's code (kernel32 5.1.2600.5512 and its
ntdll, from their symbols): DebugBreakProcess (7C85B07E) calls DbgUiIssueRemoteBreakin (ntdll
7C950041), which starts a thread in the target with RtlCreateUserThread(Process, no security
descriptor, not suspended, default stack, DbgUiRemoteBreakin, no argument) and closes its handle; that
thread (7C94FFE3) breaks in -- DbgBreakPoint inside a `__try` whose `__except` takes everything -- only
when somebody will see it: the target's PEB says a debugger is attached, or KUSER_SHARED_DATA's
KdDebuggerEnabled has bit 1 (a kernel debugger connected; Windows 2000's kernel sets and clears that bit
with the same meaning); then it ends with RtlExitUserThread(0). So a process no debugger watches runs
on, and a breakpoint a debugger hands back (DBG_EXCEPTION_NOT_HANDLED) is swallowed, not fatal.
Windows 2000 has every service the code needs -- RtlCreateUserThread, the debug port that delivers
the breakpoint (the older model), LdrShutdownThread, NtTerminateThread.

- **DbgUiIssueRemoteBreakin** (`modules/exntdll/exntdll_debugbreak.c`, forwarded by the augmented
  ntdll) is XP's, over Windows 2000's RtlCreateUserThread; kernel32's **DebugBreakProcess**
  (`exkernel.c`) is XP's over it, the status turned into the last error as XP's BaseSetLastNTError
  does.
- **DbgUiRemoteBreakin is code inside the augmented ntdll** (a routine, `tools/sysdll_routines.py`
  REMOTE_BREAKIN), because it runs in ANOTHER process, which may have no ExWrapper module loaded --
  a native program, or one started before ExWrapper was installed -- and the thread's start address
  must be valid there; ntdll is mapped at the same address in every process. Windows 2000's ntdll has
  neither `_except_handler3` nor RtlExitUserThread, so the routine carries both halves itself: a
  frame-based handler of its own on `fs:[0]` (an exception that is not an unwind is handled: RtlUnwind
  to its frame, execution resumes after the `__try`; RtlUnwind comes back through NtContinue on the
  context Windows 2000's RtlpCaptureContext took, 77FBB314 -- ESP past its arguments and EBP restored,
  EAX the return value, EBX, ECX, EDX, ESI and EDI ZERO, which is why Windows XP's __global_unwind2
  saves EBX, ESI, EDI and EBP around the call -- so the handler reads its frame again from its own
  arguments; the first build kept it in EBX, and the Windows 2000 machine showed it: after a breakpoint
  the debugger handed back, the thread faulted with ESP 0 and never ended; the host test's RtlUnwind
  now comes back as Windows 2000's does, and catches that build), and the thread's end as Windows 2000's own
  kernel32 ExitThread does it -- LdrShutdownThread, then the thread's stack released from the TEB's
  spare area (ESP moved to TEB+0xAC, as BaseSwitchStackThenTerminate at 7C57B718 does,
  NtFreeVirtualMemory of DeallocationStack, TEB+0xE0C, MEM_RELEASE) and NtTerminateThread(current
  thread, 0). XP's RtlExitUserThread asks the kernel to free the stack through the TEB flag
  FreeStackOnTermination (TEB+0xF75), which Windows 2000's kernel never reads.
- **Validation.** The routine's listing is assembled with llvm-mc and held to its contract in the CPU
  emulator (`test/host/sysdll_routines_hosttest.py`: no debugger -- no breakpoint, the stack freed, the
  thread ended with 0; a debugger -- the breakpoint raised once; handed back -- the handler unwinds and
  the thread still ends with 0; a kernel debugger bit; the four mutants of the listing caught).
  `test/xpkernel32test.c` (XPK32T.EXE), its `break-*` checks: a child no debugger watches keeps
  running; a handle without PROCESS_CREATE_THREAD gives ERROR_ACCESS_DENIED, a NULL handle
  ERROR_INVALID_HANDLE; DebugBreakProcess on itself; a child under the test's debugger reports one
  first-chance breakpoint at DbgBreakPoint from a thread that started at DbgUiRemoteBreakin, both when
  the debugger takes it and when it hands it back, and keeps running; the same through ntdll's
  DbgUiIssueRemoteBreakin. Windows XP SP3 gives these answers on the reference machine, and Windows 2000
  with ExWrapper the same (see E).

### A3. Job-membership query -- kernel32 IsProcessInJob DONE in user mode (2026-12-08)
`ntdll`: NtIsProcessInJob; `kernel32`: CreateJobSet; `ntdll`: NtCreateJobSet.
Foundation: a kernel query for "is process P in job J". W2K has jobs but no
membership query service. `kernel32!IsProcessInJob` (imported by name by Office
2010's MSO.DLL) is nevertheless implemented exactly for the questions Windows 2000
can answer (`modules/exkernel/exkernel_job.c`): with a job handle, by searching the
job's `JobObjectBasicProcessIdList` (the same JOB_OBJECT_QUERY access XP requires);
for the caller itself with no job handle, by `QueryInformationJobObject(NULL, ...)`,
which Windows 2000 documents as "the job of the calling process" and which succeeds
exactly when there is one. Another process with no job handle stays unanswerable
from user mode (the kernel keeps a process's job only in EPROCESS, and a job can
outlive every handle to it, so even a system-wide handle scan could miss it):
FALSE with ERROR_NOT_SUPPORTED, never a guess. NtIsProcessInJob and the job-set
calls remain deferred.

### A4. Boot configuration / firmware environment (EFI-era; N/A on BIOS W2K)
`ntdll`: NtAddBootEntry, NtDeleteBootEntry, NtEnumerateBootEntries,
NtModifyBootEntry, NtQueryBootEntryOrder, NtQueryBootOptions, NtSetBootEntryOrder,
NtSetBootOptions, NtTranslateFilePath, NtEnumerateSystemEnvironmentValuesEx,
NtQuerySystemEnvironmentValueEx, NtSetSystemEnvironmentValueEx.
`kernel32`: GetFirmwareEnvironmentVariableA/W, SetFirmwareEnvironmentVariableA/W.
Foundation: EFI/NVRAM access. On a BIOS machine these correctly report "not
supported"; a real implementation only applies on EFI hardware.

**DONE as Windows XP's x86 system does them (2026-12-21):** NtQuerySystemEnvironmentValueEx and
NtSetSystemEnvironmentValueEx (+Zw), forwarded by the augmented ntdll to ExNtdll
(`exntdll_sysenv.c`), give the answer of Windows XP SP3's x86 kernel -- one body for both services at
ntoskrnl 00571AC0, `mov eax, STATUS_NOT_IMPLEMENTED; ret 14h`: the x86 kernel has no EFI firmware to
ask -- and kernel32's Get/SetFirmwareEnvironmentVariableW / A are XP's code over them
(`exkernel_firmware.c`, from 7C85F325 / 7C85F3B4 / 7C85F43C / 7C85F4CF: a NULL name
ERROR_INVALID_PARAMETER, the GUID text parsed by RtlGUIDFromString, the A forms converted with
RtlAnsiStringToUnicodeString, the status turned into ERROR_INVALID_FUNCTION). The boot-entry services
stay out: on x86 Windows XP they too only fail, and no program calls them.

### A5. Registry service extensions
`ntdll`: NtRenameKey, NtSaveKeyEx, NtCompactKeys, NtCompressKey, NtLockRegistryKey,
NtLockProductActivationKeys, NtNotifyChangeMultipleKeys.
Foundation: new registry system services in the W2K kernel. (RegSaveKeyEx in
advapi32 can partially wrap the existing NtSaveKey — see the "partially
implementable" note in README once done.)

### A6. Misc kernel services
`ntdll`: NtSetEventBoostPriority, NtQueryPortInformationProcess,
NtMakePermanentObject, NtCompareTokens, NtCreateProcessEx (extended create).
`kernel32`: (GetLogicalProcessorInformation, once listed here as blocked on the
W2K-absent processor-topology class, is now shipped via the ExNtdll
NtQuerySystemInformation foundation — see the NUMA-family section below.)

### A7. Job objects: JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE -- DONE (user mode + the ExSvcHost service, 2026-12-15)
Windows XP's kernel ends every process of a job whose limits include the flag when the job's last
handle is closed (PspJobClose); Windows 2000's kernel refuses the flag and has no such step. Built
without a driver, as A1 was: kernel32's SetInformationJobObject / QueryInformationJobObject
(ExKernel, forwarded by the augmented kernel32) keep the flag's contract, and the ExSvcHost service
holds a handle to each such job and ends its processes when that handle is the only one left. See
"Steam on Windows 2000, step 7" (Chromium's sandbox needs it for every sandboxed process).

### A8. Process information: SystemProcessInformation's size report and SystemExtendedProcessInformation (NtQuerySystemInformation classes 5 and 57) -- DONE in KERNEL MODE (ExNtos.sys + ntdll routine, 2026-12-16)
Found with Chrome 49's crash handler, which wrote no dump on Windows 2000 (`chrome://crash`: "Aw,
Snap!" on both systems, `Crashpad\reports\*.dmp` on XP only; its log: `process_reader_win.cc:
NtQuerySystemInformation ... (0xc0000004)`, "thread ID ... not found in process",
"ProcessSnapshotWin::InitializeException failed"). Followed live with gdb on the Windows 2000
machine (breakpoints on Crashpad's call site in chrome.exe, 0x4806E6, and in ntdll's routine):
Chrome 49's Crashpad does NOT ask for class 57 -- its ProcessReaderWin reads every process with
**class 5, SystemProcessInformation**, sizing its buffer from ReturnLength: 16 KB first, then the
size reported plus 4 KB, twenty tries. Both kernels answer a buffer too small with
STATUS_INFO_LENGTH_MISMATCH, but (ntoskrnl 5.0.2195.7045 and 5.1.2600.5512 reverse-engineered,
XP's with its symbols):
- Windows XP's ExpGetProcessInformation copies the entries that fit and keeps counting the rest:
  ReturnLength is the size the whole answer needs;
- Windows 2000's stops at the first entry that does not fit and reports 0 (and its
  NtQuerySystemInformation answers a length below 0xB8 without looking at all): Crashpad's
  buffer stayed at 0 + 4 KB for all twenty tries.

Windows XP also has class 57, **SystemExtendedProcessInformation**: class 5 with each thread entry
grown from 0x40 to 0x60 bytes -- the thread's kernel stack base and limit (Tcb.StackBase /
Tcb.StackLimit) at +0x40 / +0x44, its Win32 start address at +0x48 (0 while
LpcReceivedMsgIdValid), the rest zero -- and each process entry's page-directory frame at +0x54;
Windows 2000's kernel has none (STATUS_INVALID_INFO_CLASS).

**Now:** both from the kernel's own data, in kernel mode. ExWrapper's driver ExNtos.sys (A9)
serves them through its device `\Device\ExNtos` (`modules/exntos/exntos_procinfo.c`), and the
augmented ntdll REROUTES its own NtQuerySystemInformation and ZwQuerySystemInformation exports
(same names, same ordinals -- what Crashpad's GetProcAddress finds) to a routine
(`tools/sysdll_routines.py`, QUERY_SYSTEM_INFORMATION):
- class 5 goes to the device (first only when Windows 2000's own service found the buffer too
  small; since A13 every class 5 query, for XP's image names): it takes Windows 2000's own class
  5 into a kernel buffer that grows until the answer fits (checked to be the sum of its
  entries), and answers from it -- the answer itself when it fits the caller's buffer (image
  name pointers moved into it), otherwise STATUS_INFO_LENGTH_MISMATCH with, in ReturnLength,
  the size the whole answer needs;
- class 57 goes to the device: the same snapshot laid out as XP's class 57, the kernel fields
  read from each thread and process found again by id with the snapshot's creation time
  (KTHREAD.StackBase +0x15C on Windows 2000 -- found in KeInitializeThread and MmGrowKernelStack
  --, StackLimit +0x1C, ETHREAD.Win32StartAddress +0x234 and LpcReceivedMsgIdValid +0x23A,
  KPROCESS.DirectoryTableBase +0x18), the idle process's threads each processor's
  KPRCB.IdleThread; the offsets checked against the running thread and process before the device
  is created (on any other kernel classes 5 and 57 keep Windows 2000's answers);
- the request is the caller's four arguments as they lie on the stack (the device is opened for
  the call, SYNCHRONIZE and synchronous I/O, and closed again); the buffer is probed 4-byte
  aligned and ReturnLength at any alignment, as XP does; a query the device does not serve (a
  kernel it did not verify, no memory for its snapshot: it answers STATUS_INVALID_INFO_CLASS,
  never a class 5 answer of Windows 2000's) and every query without the device go to Windows
  2000's own service -- the caller gets Windows 2000's own answer;
- the handle the routine opens to the device is one a caller on XP never has: the caller's own
  HandleCount in both answers leaves it out (and class 64's list, A12, does not show it).
Code inside ntdll, not a forwarder into ExNtdll: kernel32 imports NtQuerySystemInformation and
ExNtdll imports kernel32, which native processes must not load. A first build put the device's
name in the routine at an odd address: NtOpenFile refused it (STATUS_DATATYPE_MISALIGNMENT,
seen with gdb), so the routine's host test now holds every structure the services probe to
Windows 2000's alignment rules, and the name lies at a 4-byte boundary.
What stays Windows 2000's: a buffer too small is left as it is (XP fills the entries that fit
before it stops -- an answer no caller can use with that status). The image names are XP's since
A13.
Tests: `test/host/sysdll_routines_hosttest.py` runs the routine in the CPU emulator -- every other
class unchanged, class 5 found too small with and without ReturnLength and without the device,
classes 57 and 64 with and without the device, the request, the alignment of everything probed,
called and intercepted the way Chromium's sandbox intercepts it (398 checks); `test/extprocinfotest.c`
(EXTPROC.EXE): 20 of 20 on XP SP3 and 20 of 20 on Windows 2000 + ExWrapper (browser lab, after
upgrading through the installer: class 57's layout, kernel stacks, start addresses, page
directory frames, the caller's own handle count, length and probe rules; class 5's size query,
too-small buffer, no ReturnLength, and Crashpad's own loop -- 16 KB, then the size plus 4 KB: on
Windows 2000 it ended at 4 KB with 0xC0000004 before, now STATUS_SUCCESS at the second try as on
XP); 19 of 19 (before the handle-count check existed) in upgrade acceptance run #67 and 20 of 20
in run #68 on its Pentium III, every other test as before (all 10 Office applications, OFFDOC 38
of 38). Chrome 49's `chrome://crash` on Windows 2000 now writes its dump (`Crashpad\reports\*.dmp`)
and the crash handler logs no process-reading error.

### A9. SharedUserData ProcessorFeatures[PF_XMMI64_INSTRUCTIONS_AVAILABLE] (SSE2) -- DONE in KERNEL MODE (ExNtos.sys, 2026-12-15)
Windows XP's KiInitializeKernel sets KUSER_SHARED_DATA.ProcessorFeatures[10] when the processor
has FXSR and SSE2 (KeFeatureBits 0x800 and 0x10000, from CPUID); Windows 2000's kernel sets
entries 2, 3, 6, 7 and 8 the same way but never 10 -- its KiGetFeatureBits never reads CPUID's
SSE2 bit. So IsProcessorFeaturePresent(10) was FALSE on Windows 2000 on every SSE2 processor
(PFPROBE on the lab machines: XP 00110010101..., Windows 2000 00110010100...), and programs built
with Visual C++ 2015 or later (`__isa_available`) -- Mypal among them -- and others that ask this
way took their non-SSE2 code paths. Windows 2000 itself saves and restores the XMM registers
(FXSAVE, as for SSE) once it has enabled FXSR, so SSE2 code runs; only the flag was missing, and
the flag lives in the kernel's view of the shared page (0xFFDF027E; user mode sees it read-only
at 0x7FFE027E).

**Now:** ExWrapper's kernel-mode part, `ExNtos.sys` (`modules/exntos/exntos.c`), a kernel driver
(service "ExNtos", SERVICE_KERNEL_DRIVER; since A22 a boot-start driver of the load order group
"System Reserved", before that a system-start one -- either way started during kernel
initialisation, before the session manager starts the first program, so every program sees the
entry from its first instruction, as XP's kernel sets it while it starts). It sets
entry 10 by Windows XP's rule, read from the processors themselves: on every active processor
(KeSetSystemAffinityThread over KeQueryActiveProcessors) CR4.OSFXSR -- Windows 2000's own FXSR
decision, never made without a floating-point unit, which is XP's KF_FXSR -- and CPUID leaf 1's
FXSR and SSE2 bits (XP's KF_XMMI64). Unloaded, it puts the entry back as it found it. Entries
Windows 2000 already sets, and those XP SP3 does not set either (SSE3, entry 13, came later),
are left alone. Built with clang for i686 without MMX/SSE code generation (kernel code must not
touch an FPU state it does not own) and lld-link /driver against `build/ntoskrnl.lib` (the three
kernel exports it uses); `tools/fix_w2k_bss.py` now recomputes a driver's checksum after its
repair (the kernel's loader checks a driver's checksum).
The installer (`exwrapsetup.c`, Section 10g) copies it to system32\drivers (from the package's
`drivers\`), registers and starts the service -- an ExNtos service another program owns is left
alone -- and records it; an upgrade stops the running driver first (which puts the entry back)
and starts it again; the uninstall stops it, deletes the service and the file (at the restart
should Windows still hold it). The uninstall check (`harness/uninstall_offline_check.py`) looks
for the service and the file.
`test/procfeaturetest.c` (PROCFEAT.EXE) checks entries 2, 3, 6, 7, 8 and 10 against XP's rule
worked out from CPUID (3DNow! on AMD processors, whose bit XP reads), SSE2 code at work (PADDQ,
PSHUFD) and the eight XMM registers kept by four threads across hundreds of thread switches:
8 of 8 on XP SP3 and on Windows 2000 with the driver loaded (the lab's DRVLOAD before the
installer had it: PF string 0011001010000000 -> 0011001010100000, put back on stop). Mypal 78's
media timeline with the entry set: the C runtime takes its SSE2 paths, both videos further along
at +30 s (4.24 s / 5.50 s against 1.87 s / 2.72 s at +20 s before). Upgrade acceptance run #66
(installed through the installer; the acceptance machine's Pentium III has no SSE2, so the driver
rightly leaves the entry 0): PROCFEAT 6 of 6, the installer's log "kernel driver: ExNtos
started", every other test as before (all 10 Office applications, OFFDOC 38 of 38); the uninstall
check after it clean, the service and the file gone.

### A10. Fast system calls (SYSENTER, ntdll!KiFastSystemCall, SharedUserData->SystemCall) -- DONE (2026-12-17: ExNtos.sys and the augmented ntdll)
Windows XP enters the kernel with SYSENTER when the processor has it (ntoskrnl and ntdll
5.1.2600.5512 read with their symbols in Ghidra):
- every ntdll stub is `mov eax, <service>; mov edx, 7FFE0300h; call [edx]; ret <arguments>`;
  SharedUserData->SystemCall (7FFE0300h) holds KiFastSystemCall (`mov edx, esp; sysenter`) when
  every processor has SYSENTER by KiGetFeatureBits' rule (CPUID's SEP bit, not on an Intel
  family-6 processor whose (model << 8) | stepping is below 0303h), KiIntSystemCall
  (`lea edx, [esp+8]; int 2Eh; ret`) otherwise; SystemCallReturn (7FFE0304h) holds
  KiFastSystemCallRet (`ret`). The three are one 24-byte block at 7C90E4F0 (+4, +10h), which
  PspLookupKernelUserEntryPoints looks up by name when PsInitSystem phase 1 maps ntdll;
- KiLoadFastSyscallMachineSpecificRegisters loads SYSENTER_CS = 8, SYSENTER_EIP = KiFastCallEntry,
  SYSENTER_ESP = the processor's DPC stack on every processor, again after every sleep state
  (KeRestoreProcessorSpecificFeatures);
- KiFastCallEntry switches to the thread's kernel stack (TSS.Esp0) and builds the frame an
  `int 2Eh` would have built (SS 23h, ESP = EDX, EFLAGS with IF, CS 1Bh, EIP = SystemCallReturn;
  the arguments at EDX + 8), checks the thread is not a virtual-8086 one (on a mismatch, an
  invalid opcode in V86 mode to KiTrap06) and dispatches; KiTrap01 recognises a single-step trap
  at KiFastCallEntry's first instruction (a debugger stepping into SYSENTER) and resumes at
  KiFastCallEntry2, which builds the same frame with TF set, so the step completes after the
  return; the exit uses SYSEXIT unless TF is set (then `iretd`).
Windows 2000 (5.0.2195.7045) has none of it in use: its stubs `int 2Eh` to KiSystemService, which
returns with `iretd`; its kernel never loads the SYSENTER registers and never sets
KF_FAST_SYSCALL (KeFeatureBits 2FFEh); its SharedUserData ends before 300h (both words 0); its
dormant KiFastCallEntry has another register convention. Programs written for XP that enter the
kernel through [7FFE0300h], call or read KiFastSystemCall / KiFastSystemCallRet, or look these
exports up, failed on Windows 2000 (call to address 0, missing exports).

**Now -- the kernel's part, ExNtos.sys (`modules/exntos/exntos_fastcall.c`):** Windows XP's
KiFastCallEntry on Windows 2000's own dispatcher.
- On every processor (each checked first: XP's SEP rule, SYSENTER_CS 0 -- nobody else's
  SYSENTER --, the same four handlers in its interrupt table): SYSENTER_ESP = a 12 KB stack of
  its own, SYSENTER_EIP = the entry, SYSENTER_CS = 8 (last);
- the entry builds the frame an `int 2Eh` from user mode leaves at TSS.Esp0 and jumps to the
  handler of the machine's own interrupt descriptor 2Eh -- Windows 2000's KiSystemService, which
  dispatches the service, delivers APCs and user-mode callbacks and returns with `iretd`.
  KF_FAST_SYSCALL stays clear, so Windows 2000's exit never takes its own SYSEXIT (which restores
  neither EFLAGS nor TF); `iretd` restores everything the frame holds -- the caller's flags come
  back as XP's exit brings them back;
- XP's single-step case: a filter in front of interrupt descriptor 1 resumes the entry without
  TF when the debug trap came at its first instruction and builds the frame with TF (XP's
  KiFastCallEntry2); every other debug trap goes to Windows 2000's KiTrap01 untouched;
- XP's virtual-8086 case: the same comparison (Esp0 = InitialStack - 220h for a protected-mode
  thread, measured on AnyDesk, ExSvcHost and svchost threads), the same frame to Windows 2000's
  KiTrap06;
- sleep states, which lose the registers: a filter in front of interrupt descriptor 0Dh reloads
  them on the processor where a user-mode #GP(0) came while that processor's SYSENTER_CS is 0,
  and runs the instruction again (every other fault goes to KiTrap0D untouched); the
  \Callback\PowerState callback reloads every processor once the machine is back in S0. Both
  filters need interrupt gates (Windows 2000's are) -- the #GP filter must read the very
  processor that faulted;
- SharedUserData->SystemCallReturn = KiFastSystemCallRet, then SystemCall = KiFastSystemCall
  (KiIntSystemCall on processors without SYSENTER, as on XP) from the machine's own ntdll, its
  three exports checked to be exactly XP's bytes; both words must still be Windows 2000's 0.
- When: the kernel maps ntdll into the System process only after its boot drivers have started
  (PsLocateSystemDll, which IoInitSystem calls between the boot and the system-start drivers;
  ExNtos.sys is a boot driver since A22), so at boot DriverEntry registers a process-creation
  callback and the setup runs when the first process, smss, is created -- in the initialisation thread,
  before smss runs one instruction, as XP's lookup runs in that phase -- then the callback
  removes itself; started later (the installer), the driver sets up at once. Only Windows 2000's
  kernel (PsGetVersion 5.0) is taken: the entry depends on its thread, processor-block and stack
  layouts.
- Stopping: once in service the entries stay until the restart, as XP's kernel keeps its own --
  the driver takes its unload routine away. A thread may have read SystemCall and be on its way
  to SYSENTER (between the two instructions of KiFastSystemCall, suspended there by its program
  or a debugger, or waiting to run on a busy machine) for any length of time; nothing tells when
  the last one has passed, and a SYSENTER after the registers were cleared would fault in the
  program. A driver that has not put the entries in service (an older ntdll, no SYSENTER) stops
  as before. The installer (`exwrapsetup.c`, Section 10g): an upgrade over a driver that refuses
  to stop puts the new file in place as for any file in use (renamed aside, deleted at the
  restart) and logs "kernel driver: ExNtos stays until the restart"; the uninstall sets a driver
  it cannot stop to SERVICE_DISABLED before deleting its service -- the OS loader starts boot
  drivers (and the kernel system-start ones) before the service control manager deletes a service
  marked for deletion, so the restart would otherwise load it once more and keep its file.

**Now -- ntdll's part:** Windows XP's 24-byte block, byte for byte, as a header-less routine of
`tools/sysdll_routines.py` (FAST_SYSTEM_CALL) exporting KiFastSystemCall, KiFastSystemCallRet
(+4) and KiIntSystemCall (+10h) -- the recipe's `entry ... FastSystemCall+4` (an entry inside a
routine: tools/extend_pe_exports.py's RoutineEntry, tools/sysdll_recipe.py, the installer's
exaugment.c; a routine starting with a jmp must start with the whole entry header, any other is
an interface's exact bytes). ntdll's augmented image still ends at 78000000h, msvcrt's base.
Windows 2000's own system-service stubs keep entering with `int 2Eh`: its components were written
against them, and with them nothing of ntdll lies on the stack below the caller's return address
while the thread is in the kernel -- the very bytes lmhsvc's late I/O completion wrote (A11).
Rerouting every stub to XP's shape would put a return address there for every call, would grow
ntdll past msvcrt's base, and would still not reach the calls ntdll, user32 and gdi32 make from
their own code. The kernel's SYSENTER path serves every program that uses Windows XP's interface.

Verified: `test/host/exntos_fastcall_hosttest.py` -- the driver compiled with the production
flags, its entries run in Unicorn on a pretend Windows 2000 (GDT, KPCR, TSS, a thread's kernel
stack): the round trip through SYSENTER into a stand-in KiSystemService and back with `iretd`
(the frame, the registers, the caller's flags), the single-step case, every other debug trap
untouched (kernel and user), the virtual-8086 frame, the #GP reload on processors 0 and 3 and
its five pass-through cases, and 11 source mutations each caught (71 checks); it found the
first draft's comparison clobbering the caller's flags before `pushfd`.
`test/host/sysdll_routines_hosttest.py`: the block is XP SP3's 24 bytes, its listing assembles
to them, and called from Windows XP's own stub the SYSENTER sees EAX the service and EDX the
stack (the return into the stub, the caller's return, the arguments), the `int 2Eh` sees EDX at
the arguments, and the caller gets the status with its arguments popped -- in place and copied
elsewhere (1628 checks). `test/host/exaugment_hosttest.py`: the installer's augmenter places the
block once with its three entries at XP's offsets, refuses entries outside a routine and broken
entry headers (2222 checks).
`test/fastcalltest.c` (FASTCALL.EXE): the exports at XP's offsets with XP's bytes,
SharedUserData's two words by XP's rule, NtQuerySystemTime / NtQueryVirtualMemory (six
arguments) / NtYieldExecution / NtClose entered with XP's stub through SystemCall, through
KiFastSystemCall and through KiIntSystemCall (the kernel's answers, the arguments popped, EBX
ESI EDI kept), four threads at once with 20,000 calls each, and a debugger single-stepping a
child through SYSENTER and through `int 2Eh` -- the step after the kernel entry lands at the
stub's `ret`, past KiFastSystemCallRet: 18 of 18 on Windows XP SP3, 18 of 18 on Windows 2000 +
ExWrapper after the upgrade's restart (0 of 1 before: no exports), and again after a second
upgrade over the running driver (which refused to stop: "ExNtos stays until the restart", the
new file in place, the old one gone after the restart). Since the multiprocessor work below the
test also goes through every processor in turn ("processor": the thread pinned there, every
service through every entry, then 2,000 calls through each; the initial APIC ID CPUID reports
there is shown), spreads its four threads over the processors and steps the debugged child on
each processor: 19 checks on one processor, 22 on two. Read with gdb on Windows 2000:
interrupt descriptors 1 and 0Dh at ExNtos.sys's filters (interrupt gates), 06h and 2Eh Windows
2000's own; SharedUserData SystemCall = KiFastSystemCall's address, SystemCallReturn its +4.
Cycles per call under the lab's emulator (QEMU TCG, Pentium III): SYSENTER 1,247, `int 2Eh`
1,390, Windows 2000's own stub 1,413 (XP SP3: 1,131 / 1,300 / 1,105).
Sleep states: the lab machine hibernated with the entries in service (the hibernation file
reserved as Power Options does, SetSuspendState) and resumed on a powered-off processor whose
SYSENTER registers were 0 -- the session unlocked, FASTCALL 18 of 18 afterwards. (Windows 2000's
power manager notifies \Callback\PowerState with PO_CB_SYSTEM_STATE_LOCK before sleeping and
after waking: 5.0.2195.6717, the two ExNotifyCallback(ExCbPowerState, 3, ...) calls around the
sleep.)

Several processors (2026-12-17). The lab's Windows 2000 machines were installed as uniprocessor
machines: their ntdll, kernel32, win32k and winsrv are Windows 2000's uniprocessor builds (the
"uniproc" files Setup and the updates install on one processor; ntdll's seven and kernel32's five
LOCK prefixes are NOPs). The lab machine was switched the way a user does it -- Device Manager,
Computer, "ACPI Uniprocessor PC", Update Driver, "ACPI Multiprocessor PC". hal.inf's
ACPIAPIC_MP_HAL puts halmacpi.dll in as hal.dll, ntkrnlmp.exe / ntkrpamp.exe as the kernels and
the multiprocessor builds of ntdll.dll, kernel32.dll, win32k.sys and winsrv.dll, all from the
driver cache, where Rollup 1 left its own (5.0.2195.7045 kernels, 7006 HAL, ntdll and kernel32,
7034 win32k, 7029 winsrv: the same versions as the uniprocessor builds, with their LOCK prefixes);
the files in use are renamed aside and replaced at once, WFP told beforehand; WFP's cache keeps
what it had. Booted with two processors, the machine runs Windows' plain ntdll, kernel32 and
winsrv: FASTCALL 0 of 1 (no exports), and nothing of the rest of ExWrapper fails to load -- no
module of the package and none of the 24 other augmented DLLs imports anything that only the
augmented ntdll or kernel32 exports. Running ExWrapper's setup again (as after any update that
replaces those files; a step the user must take for now -- making it automatic is B18, open)
augments the multiprocessor builds and keeps them as the originals; after
its restart FASTCALL 22 of 22 on two processors: each processor's calls through every entry with
the thread pinned there (initial APIC IDs 0 and 1), four threads spread over both, the debugger
stepping its child through SYSENTER and through `int 2Eh` on each processor (shared 1,994 /
SYSENTER 2,245 / `int 2Eh` 6,779 cycles per call under the emulator's multiprocessor kernel).
The QEMU monitor shows both processors' interrupt tables (80036400h and the second processor's
own) with descriptors 1 and 0Dh at ExNtos.sys's filters (interrupt gates), 06h and 2Eh the
multiprocessor kernel's own. Three FASTCALL.EXE at once -- both processors busy, three debuggers
stepping -- 22 of 22 each; hibernated with both processors and resumed: 22 of 22, the gates still
in place on both. Uninstalling then puts the multiprocessor originals back in system32 and WFP's
cache, and Windows starts on two processors.

What the switch showed about the uninstaller. Windows 2000 refuses the uniprocessor builds on
several processors -- not in the kernel, whose MmVerifyImageIsOkForMpUse (5.0.2195.7045,
4D3C72h) looks only at IMAGE_FILE_UP_SYSTEM_ONLY, which these files do not carry, but in ntdll's
own loader: LdrpValidateImageForMp (5.0.2195.7006, 77F8B46Eh) reads each image's LockPrefixTable
and, for a NOP where a LOCK belongs on a machine with more than one processor, raises
STATUS_IMAGE_MP_UP_MISMATCH -- for ntdll itself in smss.exe, the first process, that is "STOP:
c0000249 {UP/MP Image Mismatch} The image ntdll.dll has been modified for use on a uniprocessor
system" at every start. The uninstaller put a backup back whenever Windows' file in system32 was
not newer than it; after the switch the multiprocessor builds have the backups' very versions, so
uninstalling right after the switch put the uniprocessor ntdll, kernel32 and winsrv back, and
Windows stopped with c0000249 at the next start (reproduced in the lab with the previous
installer). Now a file Windows put in system32 since the install stays, whatever its version, and
WFP's cache copy of it -- still ExWrapper's uniprocessor augmentation, which hal.inf does not
touch -- becomes Windows' file too (exwrapsetup.c: BackupStillApplies, ReplaceAugmentedCacheCopy;
the two cache copies WFP holds open at the restart): uninstalling right after the switch leaves
the multiprocessor builds in both places, "kept (Windows has updated it since)" in the log, and
Windows starts on two processors.
Upgrade acceptance run #75 on its own Windows 2000 install (2026-12-17): FASTCALL 18 of 18,
every other test as before (WAITALL 15, PROCFEAT 6, IMGBASE 63, WTSSESS 27, ...), all 10 Office
applications started, OFFDOC 38 of 38, PWRBTN 2 of 2; the uninstall check after it clean -- the
driver could not be stopped there (its fast system calls in service), so the uninstaller
disabled and deleted its service: after the restart the machine was as Windows had it, 26
originals back, no ExNtos.sys and no service.
Upgrade acceptance run #76 with two processors (2026-12-17): the Office master of the upgrade
runs (ExWrapper and Office installed on a uniprocessor machine) switched to "ACPI Multiprocessor
PC" in Device Manager as above and kept as a qcow2 overlay over the uniprocessor master;
`EXW_PROCESSORS=2 harness/run-acceptance.sh --upgrade` boots it with two processors (the harness
boots a qcow2 system image as such), runs ExWrapper's setup again -- the user's path after the
switch -- and checks everything: every test passed, FASTCALL 22 of 22 (each processor's entries,
APIC IDs 0 and 1; threads over both; the child stepped on each), WAITALL 15, PROCFEAT 6, IMGBASE
63, WTSSESS 27, SVCSESS 12, NOIMPORT 6, FIBERS 11, ..., all 10 Office applications started,
OFFDOC 38 of 38, PWRBTN 2 of 2, no FAIL line. The uninstall check after it, with two processors
and the multiprocessor builds as the originals (`harness/uninstall_offline_check.py` reads qcow2
images too): clean -- Windows started again on two processors, the 26 originals back byte for
byte in system32 and WFP's cache, nothing of ExWrapper left. Upgrade acceptance run #77 with the
same build on the uniprocessor Office master, one processor: every test passed, FASTCALL 19 of
19 (19 of 19 on Windows XP SP3 too), all 10 Office applications, OFFDOC 38 of 38, PWRBTN 2 of 2;
the uninstall check after it clean, 26 originals back.

### A11. A satisfied wait for ALL objects: the wait status (KiWaitTest) -- DONE at the system-service boundary (ntdll routine, 2026-12-15; the routine takes the system-call trap itself since 2026-12-16)
Found while testing A9 (PROCFEAT's wait for its four threads answered WAIT_OBJECT_0 + 3 on
Windows 2000). Both kernels satisfy a WaitAll wait the same way -- every object signalled at
once, each acquired -- but report it differently once the waiting thread had to block
(ntoskrnl 5.0.2195.7045 and 5.1.2600.5512 reverse-engineered, XP's with its symbols):
- Windows 2000's KiWaitTest, run by the thread whose signal completes the wait, satisfies it
  there (KiWaitSatisfyAll) and wakes the waiter through KiUnwaitThread, which ORs that wait
  block's WaitKey -- the object's index -- into the thread's WaitStatus: WAIT_OBJECT_0 + n, or
  WAIT_ABANDONED_0 + n when a mutex was abandoned, n the index of the object signalled last;
- Windows XP's KiWaitTest wakes a WaitAll waiter with STATUS_KERNEL_APC only; the waiter's own
  KeWaitForMultipleObjects loop finds every object signalled, satisfies the wait and returns its
  WaitStatus: WAIT_OBJECT_0, or WAIT_ABANDONED_0 (KiWaitSatisfyAll sets it) -- never an index.
A wait satisfied at once answers WAIT_OBJECT_0 / WAIT_ABANDONED_0 on both. The documentation
allows any index for a wait-all, but programs written for XP test `== WAIT_OBJECT_0`; on Windows
2000 such a test failed whenever the last object signalled was not the first of the array. User32's
MsgWaitForMultipleObjects(Ex) with fWaitAll / MWMO_WAITALL appends the thread's input event to
the array: when a posted message completed the wait, Windows 2000 answered WAIT_OBJECT_0 + nCount,
the value that otherwise means "input arrived" -- XP answers WAIT_OBJECT_0.

**Now:** XP's answer at the system-service boundary, without a kernel change: the augmented
ntdll REROUTES its own NtWaitForMultipleObjects and ZwWaitForMultipleObjects exports (same names,
same ordinals) to a routine inside ntdll itself (`tools/sysdll_routines.py`,
WAIT_FOR_MULTIPLE_OBJECTS): Windows 2000's own system service, then, for a WaitAll wait
(WaitType 0) reported satisfied, STATUS_WAIT_1..63 -> STATUS_WAIT_0 and
STATUS_ABANDONED_WAIT_1..63 -> STATUS_ABANDONED_WAIT_0; every other answer (a WaitAny index,
STATUS_TIMEOUT, STATUS_ALERTED, STATUS_USER_APC, errors) as it is. Code inside ntdll, not a
forwarder: ntdll's imports reach every process, the native ones among them, which must load
nothing but ntdll -- the routine loads nothing. kernel32's WaitForMultipleObjects(Ex), user32's
MsgWaitForMultipleObjects(Ex) and ole32's CoWaitForMultipleHandles all reach it through
ntdll's export (the augmented ntdll's bumped time stamp makes every binding to the original
re-snap). The recipe has a new edit for it, `reroute NAME ROUTINE` (tools/sysdll_recipe.py,
tools/extend_pe_exports.py's `reroutes`, the installer's exaugment.c): the export keeps its name
and ordinal, the routine reaches the service the export had.

The routine enters the kernel ITSELF, exactly as ntdll's stub does -- `mov eax, <the service
number of the machine's own NtWaitForMultipleObjects stub>; lea edx, [esp+4]; int 2Eh` -- and does
not call the stub (2026-12-16). Its first form called the stub with a copy of the five
arguments, so while the thread waited 0x18 bytes of the routine (the copy and its return
address) lay below the caller's return address. Windows 2000's own components write there:
lmhsvc.dll, the TCP/IP NetBIOS Helper inside services.exe, sends NetBT an asynchronous IOCTL
whose I/O status block lies in a function's frame that has returned when the request
completes, then waits in NtWaitForMultipleObjects; when a NetBIOS name query arrives from the
network, the I/O manager writes the status block 0x18..0x1C bytes below the waiter's return
address -- dead bytes under the stub, the routine's return address under the first form
(IoStatus.Information, 0). The wait returned to address 0; services.exe's unhandled-exception
filter called DebugBreak, which with no debugger raised a breakpoint into the same filter
until the stack ran out; csrss ended services.exe (STATUS_ABANDONED, 0x80: its LPC_EXCEPTION
path) and winlogon restarted the machine a minute later ("The system process services.exe
terminated unexpectedly with status code 128"), every few minutes, on a network with a second
machine. Found in the browser lab with the kernel debugger: csrss's NtTerminateProcess(services,
0x80) from csrsrv's LPC_EXCEPTION branch, the access violation at address 0 on lmhsvc's thread
with lmhsvc.dll+0x143e (after `call [NtWaitForMultipleObjects]`) at [esp], a write watchpoint
on lmhsvc's import slot (only the loader wrote it, with the routine's address), the IOCTL with
its stack status block (lmhsvc.dll+0x14ec). With the trap taken in the routine the stack during
the wait is the stub's own on every machine. The recipe gained the field for it,
`service@OFFSET=Export` (the imm32 of the routine's `mov eax` takes the service number the
machine's own stub of that export loads; the installer refuses the DLL when that export is not
exactly a Windows 2000 system-service stub -- nothing is guessed). LTRACE's /locks and wait
reports find the wait's arguments in the routine as in a stub (the trap is 0x1B bytes in), and
still follow an older installation's routine to the stub it calls.
Tests: `test/host/sysdll_routines_hosttest.py` runs the routine in the CPU emulator for six wait
types x 24 statuses, called and intercepted the way Chromium's sandbox intercepts a non-stub
entry, against an emulated kernel answering its int 2Eh: the stub's service number in EAX, EDX
at the caller's arguments, nothing below the caller's return address during the trap, and the
dead stack below the caller overwritten during every wait (lmhsvc's late status block) -- with
a control showing the first, stub-calling form loses its return address to that write;
`test/host/exaugment_hosttest.py` holds the installer's reroute to the build's and checks its
rules, the service number among them (a service export that is no stub, a field not after a
`mov eax`, a non-zero template: refused); `test/waitalltest.c` (WAITALLT.EXE): 15 of 15 on XP
SP3 -- before the wait, blocked with the last object 0, 1 or 3, the auto-reset events acquired,
an abandoned mutex before and while blocked, WaitAny, timeout, WAIT_IO_COMPLETION, an invalid
handle, the native call with WaitAll and WaitAny, MsgWaitForMultipleObjects with fWaitAll -- and
15 of 15 on Windows 2000 + ExWrapper in upgrade acceptance run #66 (the rerouted ntdll in every
process from the boot on; every other test as before, all 10 Office applications, OFFDOC 38 of
38); the uninstall check after it clean (ntdll back to Windows' own, byte for byte). On the
browser lab's Windows 2000 machine (SSE2 processor) before and after upgrading ExWrapper through
its installer: before, 10 of 15 -- blocked-last-1 answered 1, blocked-last-3 3, abandoned-blocked
0x81, the native WaitAll 1 and msgwait-all 2 (WAIT_OBJECT_0 + nCount: "input arrived"); after,
15 of 15, with PROCFEAT 8 of 8 (entry 10 set at boot by the installed driver, SSE2 code running,
XMM state kept) and Chrome 49's and Mypal 78's page checks as before (Chrome 32 passed, 0 failed
over HTTP and 34, 0 over HTTPS, its sandbox on; Mypal 31 passed, the one failure its absent
geolocation, as on XP), Mypal's four media playing. With the trap-taking routine: upgrade
acceptance run #74 (WAITALL 15 of 15, every other test, all 10 Office applications, OFFDOC 38
of 38) and the uninstall check after it clean (2026-12-17).

### A12. SystemExtendedHandleInformation (NtQuerySystemInformation class 64) -- DONE in KERNEL MODE (ExNtos.sys + ntdll routine, 2026-12-16)
Found once A8 let Chrome 49's crash handler write its dump: its log then said
`process_info.cc: NtQuerySystemInformation SystemExtendedHandleInformation: {Invalid Parameter}`
-- Crashpad's ProcessInfo::Handles reads the crashed process's handles with class 64 (2 MB, then
twice the size, five tries) for the dump's handle list, and Windows 2000's kernel has only class
16 (SystemHandleInformation): the same handles with 16-bit process ids, handle values and type
indexes. Windows XP's class 64 (ntoskrnl 5.1.2600.5512 with its symbols: ExpGetHandleInformationEx,
ObGetHandleInformationEx, ExSnapShotHandleTablesEx, ObpCaptureHandleInformationEx): NumberOfHandles
and a Reserved field it does not write, then 28 bytes per handle of every handle table -- Object
(the body), UniqueProcessId and HandleValue at full width, GrantedAccess, CreatorBackTraceIndex
(0 unless the kernel keeps creation traces), ObjectTypeIndex (16 bits), HandleAttributes and a
Reserved field it does not write; a buffer shorter than the 8-byte header gives
STATUS_INFO_LENGTH_MISMATCH and ReturnLength 0; otherwise every handle is counted and those that
fit are written, ReturnLength the size of the whole answer.

**Now:** ExNtos.sys answers it (`modules/exntos/exntos_handleinfo.c`) through the same device and
ntdll routine as A8, walking each process's handle table the way Windows 2000's own
ObFindHandleForObject does: holding the kernel's kill mutant (ObpInitKillMutant -- ObKillProcess
holds it while a dying process destroys its table; NtDuplicateObject and NtQueryInformationProcess
take it too), the table from EPROCESS.ObjectTable (+0x128) while it is still on the kernel's list
of handle tables, enumerated with the kernel's ExEnumHandleTable (which locks the table and each
entry). Each entry gives what Windows 2000's own class 16 capture (ObpCaptureHandleInformation)
reads, at full width: the object header (its low three bits are the handle attributes; the body
is 0x18 further), OBJECT_TYPE.Index (+0x4C) of the header's type, the granted access, the table's
UniqueProcessId (+0x10), the handle value. The processes are those of one class 5 snapshot,
referenced before the mutant is taken, in the order XP walks its tables (creation order). The
mutant is not exported: its address is read from ObFindHandleForObject's own code (the object it
waits for with KeWaitForSingleObject) and accepted only as a mutant inside the kernel's image; at
start the whole walk is checked end to end -- a handle opened to the running process must be found
once, with its object, access, attributes and the process type's index -- and on any other kernel
class 64 keeps Windows 2000's answer (STATUS_INVALID_INFO_CLASS).
The handle the routine opened to the device for the query is not listed (XP's caller has none).
Found on the way: a data import declared `__declspec(dllimport) PVOID *PsProcessType` reads the
first ULONG of the object type, not the type (the name of a dllimport variable is the variable;
the DDK's `*PsProcessType` goes through the import slot) -- the start check refused class 64
until the declaration was the variable itself; gdb on the running kernel showed the structures
were as expected.
Tests: `test/exthandletest.c` (HANDLEX.EXE): 13 of 13 on XP SP3 and 13 of 13 on Windows 2000 +
ExWrapper (browser lab, after upgrading through the installer) -- the header-only and too-small
rules, the Reserved fields left alone, this process's own handles (an inheritable event, a mutex
protected from closing, a SYNCHRONIZE-only duplicate) with their values, objects, access,
attributes and type indexes, the same handles as class 16 lists them (the device's handle left
out), the probe rules and Crashpad's loop (STATUS_SUCCESS at the first try on both); 13 of 13 in
upgrade acceptance run #68 (every other test as before; the uninstall check after it clean: the
service, the driver and ntdll back to Windows' own). Chrome 49's
crash dump on Windows 2000 now has the nine streams XP's has -- system, misc, the crashed
renderer's 7 threads, the exception (0xC0000005), modules, Crashpad's info, memory regions, the
HandleData stream (162 handles, by type; 141 on XP, whose renderer loads fewer modules) and
memory -- where it had eight, no handle list, before; its log has no error.

---

### A13. Process image names: the whole file name, in any script (SystemProcessInformation's ImageName, classes 5 and 57) -- DONE in KERNEL MODE (ExNtos.sys + ntdll routine, 2026-12-16)
Seen in every process list: Windows 2000 names a process by EPROCESS.ImageFileName, 16 bytes
MmInitializeProcessAddressSpace fills when the process is created -- the last component of its
image file's name, the first **15 characters**, each **cut to its low byte**. On Windows 2000
`steamwebhelper.exe` is `steamwebhelper.`, `ProcessImageNameProbeChild.exe` is
`ProcessImageNam`; a program named in Cyrillic, Greek, Arabic, Hebrew, Chinese, Japanese or Korean
letters shows other characters (`Пример-例子-Παράδειγμα.exe` came out as
`\u001F@8<5@-\u008BP-\u00A0\u00B1\u00C1\u00AC\u00B4`), and one whose first character's low byte is 0
(U+0100, U+0400, U+4E00...) has no name at all. Class 5 (Task Manager, Toolhelp32's szExeFile,
every process list) and class 57 give these names. Windows XP (ntoskrnl 5.1.2600.5512 with its
symbols: ExpGetProcessInformation, SeLocateProcessImageName, PsReferenceProcessFilePointer,
SeInitializeProcessAuditName) names every process but the idle process after the file its image
section was made from -- EPROCESS.SectionObject -> SECTION.Segment -> ControlArea -> FilePointer,
whose name ObQueryNameString asks the file system for -- the last component, whole, in UTF-16
(Length its bytes, MaximumLength (Length + 8) & ~7, a NUL after it); it works each name out once
per process and keeps it (EPROCESS.SeAuditProcessCreationInfo); System, which has no section,
gets ImageFileName widened. The name is the file system's: a file started as
`caseprobechild.exe` is listed as `CaseProbeChild.exe` (seen on XP's NTFS).

**Now:** the same from Windows 2000's own foundations (`modules/exntos/exntos_imagename.c`).
Windows 2000's EPROCESS has no SectionObject: it keeps the image section as a handle in the
process's own handle table (EPROCESS.SectionHandle, +0x1AC, which PspCreateProcess duplicates
there -- value 4 in every process seen), and its own MmGetFileNameForSection, through which the
debugger support opens a debugged process's image file, reaches the file from that handle:
ObReferenceObjectByHandle(SectionHandle, MmSectionObjectType) -> u.Flags.Image (+0x20, bit 0x20)
-> Segment (+0x14) -> ControlArea (+0x00) -> FilePointer (+0x24) -> ObQueryNameString. ExNtos.sys
does the same: the handle looked up in the process's table without attaching to it (under the
kernel's kill mutant, as Windows 2000's NtDuplicateObject reaches another process's table --
`ExnReferenceProcessHandleObject`, exntos_handleinfo.c), then XP's steps: the file object
referenced, its name asked of ObQueryNameString (a second time with the size it reports when the
path passes 1 KB), the last component kept. The handle is the process's, which may have closed
it, and the value may name something else by then: the object must be a section, an image
section, whose file pointer is a file object (each by its object header's type), and the file
object must be the one the process was created from -- its FileName must give ImageFileName
exactly as Windows 2000 derived it (the first 15 characters' low bytes). Otherwise -- and for the
idle process, System, a process that has ended, a name the file system cannot give -- the entry
keeps Windows 2000's name, which is XP's own fallback.
Like XP, each name is worked out once per process and kept, under the process's id and creation
time, shared by reference between the table and the queries using it, and let go once no query
has seen its process (the first build asked the file system for every process at every query:
4.5 ms a class 5 query in the emulator against XP's 0.37 ms; kept, 0.7-0.9 ms, most of the rest
the device's open and close). The routine now sends every class 5 query to the device (A8); the
device answers class 5 and 57 with these names and the sizes they make.
Tests: `test/host/exntos_imagename_hosttest.py` -- the module itself, built 32-bit under
AddressSanitizer and UndefinedBehaviorSanitizer against a stand-in kernel (processes with handle
tables, image and data sections, file objects, a file system that answers, fails, cannot report a
size or needs a second buffer): every name above, every fallback, the kept names shared, asked
once, kept by a query in flight when a newer query lets them go, two overlapping queries asking
once and keeping one name per process, every allocation failing in turn without a leak or a wrong
name, the lock never held while the file system or a handle table is asked (53 checks; seven
deliberate bugs in the module, each caught). `test/procnametest.c` (PNAMES.EXE): 11 of 11 on XP
SP3 and 11 of 11 on Windows 2000 + ExWrapper (browser lab, after upgrading through the
installer; 5 of 11 before): copies of itself named past 15 characters, in Cyrillic, Chinese and
Greek letters, with characters whose low byte is 0, started under another case of the name (the
file system's name, as on XP), the name layout, class 57's names against class 5's, Toolhelp32's
szExeFile; 11 of 11 in upgrade acceptance run #69 on its own Windows 2000 install (every other
test as before: EXTPROC 20 of 20, HANDLEX 13 of 13, all 10 Office applications started, OFFDOC 38
of 38; the uninstall check after it clean). A lab stress run (several threads querying classes 5, 57 and 64 while 585 processes
with such names started and ended, a third of them closing every handle they had, the section
handle among them) gave no error and no malformed answer; read with gdb afterwards, the kernel's
table held one name per running process, each with the table's reference alone. Chrome 49's
crash dump on Windows 2000 still has XP's nine streams; Mypal 78 (both builds) starts as before.

---

### A14. ProcessImageFileName (NtQueryInformationProcess class 27) and psapi's GetProcessImageFileNameW / A -- DONE in KERNEL MODE (ExNtos.sys + ntdll routine + ExKernel, 2026-12-16)
Found with Mypal 78: its xul.dll imports `PSAPI!GetProcessImageFileNameW` statically and calls it
for the process that owns a window (a check whether that process is `explorer.exe`, by the name's
last 12 characters) and for each process about:performance lists (with GetProcessTimes and
GetProcessMemoryInfo); it looks up QueryFullProcessImageNameW at run time and goes on without it,
as on XP, which does not have it. Windows 2000's psapi.dll has neither GetProcessImageFileNameW nor
GetProcessImageFileNameA, and its kernel has no class 27 (STATUS_INVALID_INFO_CLASS). ExWrapper
forwarded the W form to a function that answered with the DOS path from GetModuleFileNameExW
(`E:\PIMAGE.EXE`), a buffer too small with part of it and no error, and had no A form at all.
Windows XP (ntoskrnl 5.1.2600.5512 and psapi 5.1.2600.5512 reverse-engineered, the kernel with its
symbols):
- NtQueryInformationProcess class 27 probes the buffer (4-byte aligned) and ReturnLength (any
  alignment) for a user-mode caller, references the process by handle for
  PROCESS_QUERY_INFORMATION (ObReferenceObjectByHandle with PsProcessType and the caller's mode:
  STATUS_ACCESS_DENIED, STATUS_INVALID_HANDLE...), and takes its name from
  SeLocateProcessImageName -- the whole name of the image file, the same one class 5 takes its
  last component from (A13), STATUS_UNSUCCESSFUL for a process without a section (System);
- the answer is a UNICODE_STRING followed by the characters and a NUL, its Buffer pointing just
  after it (the caller's buffer + 8), MaximumLength the characters' bytes plus the NUL's;
  ReturnLength is 8 + MaximumLength whatever the buffer, and a buffer shorter than that gives
  STATUS_INFO_LENGTH_MISMATCH with nothing written to it;
- psapi's GetProcessImageFileNameW allocates nSize * 2 + 8 bytes, asks class 27 with exactly that
  size, turns STATUS_INFO_LENGTH_MISMATCH into STATUS_BUFFER_TOO_SMALL and every failure into
  SetLastError(RtlNtStatusToDosError(status)) and 0 (a buffer too small: ERROR_INSUFFICIENT_BUFFER,
  122); otherwise it copies Length bytes, adds a NUL when the characters are fewer than nSize and
  returns the characters;
- GetProcessImageFileNameA asks the same way and converts with WideCharToMultiByte(CP_ACP, 0,
  Buffer, **Length** -- the byte count, as the character count --, lpImageFileName, nSize, NULL,
  NULL), returning what it wrote less one, 0 when the conversion fails: the string is the name
  and its NUL, the count twice the characters less one in a single-byte code page (XP SP3 returned
  131 for a 66-character name), and a name longer than half of nSize does not fit. That is XP's
  contract, kept as it is.

**Now:** ExNtos.sys answers class 27 through its device (`modules/exntos/exntos_procinfo.c`, a
second request, IOCTL 0x222004: the caller's five arguments as they lie on the stack). The probes
and the reference are XP's -- the buffer and ReturnLength probed for a user-mode caller,
ObReferenceObjectByHandle(handle, PROCESS_QUERY_INFORMATION, PsProcessType, the requestor's mode)
-- and the name is the one A13 finds and keeps (`modules/exntos/exntos_imagename.c`,
ExnHoldProcessImageFileName): the kept names now hold the whole name (class 5 takes its last
component, class 27 all of it), so a process named by either class is asked of the file system
once; a process not yet named is looked up from the referenced process itself (its section handle,
verified as for class 5) and kept, marked with the newest class 5 query's generation so that the
next class 5 query lets it go once its process has ended. What has no name answers as XP:
STATUS_UNSUCCESSFUL for System and for a process whose image file cannot be verified, the file
system's own status when it cannot name the file. The augmented ntdll REROUTES its own
NtQueryInformationProcess and ZwQueryInformationProcess exports to a routine
(`tools/sysdll_routines.py`, QUERY_INFORMATION_PROCESS, 193 bytes): class 27 goes to the device,
every other class -- and class 27 when the device is absent or does not serve it (a kernel it did
not verify: it answers STATUS_INVALID_INFO_CLASS) -- to Windows 2000's own service, unchanged.
psapi's two functions are XP's code over it (`modules/exkernel/exkernel_psapi.c`, forwarded by
the augmented psapi.dll): the allocation, the query, the status mapping, the copy, the NUL and the
ANSI conversion are XP's step for step (nSize * 2 + 8 worked out in 32 bits, as XP does); the one
difference is invisible -- XP's A conversion reads past the name into the rest of its allocation
(as far as twice the name, past the allocation's end for a long name), so ExKernel's allocation
is zeroed and has room past the size asked of the kernel for as many bytes again as a name can
have, keeping that read inside its own memory. Without
the driver (an unverified kernel) the two functions fall back to the DOS path Windows 2000 can
give (GetModuleFileNameExW), the only name there is then.
Two differences remain. A process that ended before anything named it (its handle still open)
has lost its handle table, so its section handle cannot be looked up any more: class 27 answers
STATUS_UNSUCCESSFUL where XP, which keeps the section object until the process object goes, still
names it (a process named while it ran keeps its name until a class 5 query no longer lists it).
And a process whose token cannot open `\Device\ExNtos` -- a locked-down sandbox token, every group
of which is deny-only, opens nothing that has a DACL -- gets Windows 2000's own answers, for this
class as for classes 5, 57 and 64 (A8, A12, A13); XP's kernel answers such a process too.
Tests: `test/host/sysdll_routines_hosttest.py` runs both query routines in the CPU emulator --
every class the routine leaves alone, the driver's classes with and without the device, the request
and its size, the alignment of everything probed, called directly and intercepted the way
Chromium's sandbox intercepts ntdll (1287 checks; a wrong class compare, a wrong IOCTL and a wrong
request size each caught); `test/host/exntos_imagename_hosttest.py` adds class 27 to the stand-in
kernel -- the whole name, one kept name shared with class 5, asked once, released, System, a
failing file system's status, a reused or non-section handle, a name kept by class 27 let go by
class 5 once its process ended, the lock released -- 64 checks under AddressSanitizer and
UndefinedBehaviorSanitizer. `test/procimagetest.c` (PIMAGE.EXE): 12 of 12 on XP SP3 and 12 of 12 on
Windows 2000 + ExWrapper (browser lab, after upgrading through the installer; 0 of 9 before): class
27 for itself (`\Device\HarddiskVolume2\PIMAGE.EXE`, Length 68, MaximumLength 70, ReturnLength 78)
and the shell (`\Device\HarddiskVolume1\WINNT\explorer.exe`), the size query, a buffer too small, a
handle without PROCESS_QUERY_INFORMATION (0xC0000022), a bad handle (0xC0000008),
GetProcessImageFileNameW (34 characters), too small (0, error 122), exactly the characters and
their NUL (the name), exactly the characters (0, error 122: XP asks the kernel with that size, and
class 27 needs room for the NUL), GetProcessImageFileNameA (the same string; 67 returned for 34
characters, XP's count -- 133 for 67 on XP), and a buffer the string fits but XP's conversion does
not (0, error 122, as on XP); 12 of 12 in upgrade acceptance run #70 on its own Windows 2000
install (every other test as before: PNAMES 11 of 11, EXTPROC 20 of 20, HANDLEX 13 of 13, all 10
Office applications started, OFFDOC 38 of 38; the uninstall check after it clean, ntdll and psapi
back to Windows' own). A lab stress run -- a thread asking class 27 for every process of a class 5
answer while two others queried classes 5, 57 and 64 and 462 processes started and ended --
answered 480,468 names in 528,418 queries, the rest STATUS_UNSUCCESSFUL (System, and processes that
had ended between the list and the query), and no malformed answer; read with gdb afterwards, the
kernel's table held one whole name per running process, each with the table's reference alone, and
the next class 5 query let the ended ones go. Mypal 78 (both builds) shows about:performance's task
list; Chrome 49 starts with its sandbox and writes its crash dump as before.

### A15. The power button: Windows XP's orderly shutdown -- DONE (ExWinlogon, validated W2K == XP, 2026-12-16)
Found while comparing Chrome 49's shutdown on the two systems: after Windows shut down with Chrome
running, Chrome on Windows 2000 opened with "Restore pages? Chrome didn't shut down correctly", on
XP it did not. Chrome itself behaves the same on both: shut down from the Start menu, Windows 2000
sends WM_QUERYENDSESSION and WM_ENDSESSION to every program as XP does, and Chrome writes its state
(its Local State then reads execution phase 700, exited cleanly -- XP's values) and opens without
the bubble. The difference is the power button. A probe program (WM_QUERYENDSESSION /
WM_ENDSESSION logged to COM1, with and without Chrome's SetProcessShutdownParameters(0x27F,
SHUTDOWN_NORETRY)) got both messages on XP when the ACPI power button was pressed, and none on
Windows 2000, whose programs are simply ended. The two systems' power policies differ
(NtPowerInformation SystemPowerPolicyCurrent): Windows 2000's power button is Action
PowerActionShutdownOff (6), Flags 3, EventCode 0 -- the kernel asks winlogon for the action and
winlogon calls NtSetSystemPowerState(PowerActionShutdownOff, ...) itself (seen with gdb on the
running machine), a shutdown no program is told about; Windows XP's is Action PowerActionNone,
Flags 3, EventCode POWER_USER_NOTIFY_SHUTDOWN (0x10) -- the kernel only passes the event on
(ntoskrnl 5.1.2600.5512 with its symbols: PopTriggerSwitch -> PopSetPowerAction stores the event
code and sets the notification work, PopPolicyWorkerNotify hands it to win32k's power callout),
and user mode shuts down the way the Start menu does. Windows 2000 accepts XP's policy, but then
nothing answers the event: the button does nothing. Building it means a handler for that event
on Windows 2000 (win32k and winlogon there have none) that starts XP's orderly shutdown, with
Windows 2000's own action kept as the fallback -- a change to how the whole machine shuts down,
for every program, not taken without the user's go-ahead. Until then: shut down from the Start
menu, which every program on Windows 2000 is told about as on XP.

*Go-ahead given (2026-12-16); the user-mode side reverse-engineered, not built yet.* Both
systems' win32k hand the event to winlogon the same way: XP's xxxUserPowerEventCalloutWorker
(win32k 5.1.2600.5512 with its symbols), for PsW32EventCode, posts WM_LOGONNOTIFY (0x4C) with
wParam 10 and the event code as lParam to winlogon's SAS window (gspwndLogonNotify). The
difference is winlogon. Windows 2000's winlogon (5.0.2195.6997, the Rollup 1 file) routes
wParam 10 through its jump table to its power-event handler, which knows three bits of the code
-- 2 (play the power event's sound, else Beep), 1 (a hard-error message box) and 4 (a COM
notification) -- and ignores POWER_USER_NOTIFY_BUTTON (0x08) and POWER_USER_NOTIFY_SHUTDOWN
(0x10). XP's winlogon (5.1.2600.5512 with its symbols; SasPowerEvent, its code interleaved with
the activation code's indirect jumps) tests 0x18 as well: unless a shutdown is already under
way or winlogon is in a state that excludes it, it changes state for the SAS, calls
ShellACPIPowerButtonPressed (the "ask" dialog for 0x08, the answer "shut down" for 0x10), and
takes the answer down its own logoff/shutdown path -- the one the Start menu's ExitWindowsEx
reaches, every program asked with WM_QUERYENDSESSION. What building it takes on Windows 2000:
code inside winlogon that answers wParam 10 / 0x10 by starting that same path. Winlogon's
documented extension point for such code is a notification package (Winlogon\Notify, loaded
by winlogon at start-up), which could subclass the SAS window in winlogon's own process; the
request it would then make is the one Windows 2000's winlogon already serves -- its LOGON_LOGOFF
handler stores the request's flags as the terminal's logoff flags and routes
WLX_SAS_TYPE_USER_LOGOFF -- but the exact flags the system passes with a Start-menu shutdown
must be taken from Windows 2000's own code first (they are set where ExitWindowsEx's request
reaches winlogon), not guessed: a mistake there runs in winlogon, at every shutdown, on every
machine. The power policy needs the same care: Windows 2000's Power Options writes
PowerActionShutdownOff for "power off", so the policy would be translated to XP's (None + the
event) whenever it is written.

*Built (2026-12-16): `modules/exwinlogon/exwinlogon_power.c`.* Taken from Windows 2000's own
code and the running machine, nothing guessed:
  * what the press does on Windows 2000 (hardware breakpoints on the kernel's
    NtInitiatePowerAction, NtSetSystemPowerState and NtShutdownSystem, found through
    KeServiceDescriptorTable; ntoskrnl 5.0.2195.7045): win32k hands the policy's request to
    winlogon's SAS window as WM_LOGONNOTIFY wParam 4, lParam the request {action, minimum
    system state, flags}; winlogon's case 4 (5.0.2195.6997 @ 0x01016395) shows "shutting
    down" and calls NtSetSystemPowerState(6, 1, 0x20000003) -- PowerActionShutdownOff,
    POWER_ACTION_QUERY_ALLOWED | UI_ALLOWED | LOCK_CONSOLE -- within the second; the machine
    was off three seconds after the press and Notepad's unsaved text was gone;
  * what XP does with the same press (the same breakpoints in XP's kernel): no
    NtSetSystemPowerState, NtInitiatePowerAction or NtShutdownSystem for as long as Notepad
    waits on its "Save changes?" -- the session is being ended first, every program asked;
  * the request Start > Shut Down makes of Windows 2000's winlogon (a breakpoint on win32k
    5.0.2195.7034's _PostMessage, WM_LOGONNOTIFY only): csrss posts wParam 0 (LOGON_LOGOFF)
    with lParam 9 -- EWX_SHUTDOWN | EWX_POWEROFF, nothing else.
ExWinlogon, ExWrapper's winlogon notification package (the documented extension point; the
same package records the session changes, see "Session-change notifications" below), puts a
window procedure in front of the SAS window (class "SAS window class", the same in every
language) at the first logon. While a user is logged on, a request of the power policy to shut
down that allows queries and is not critical becomes the Start menu's own request, posted to
the same window: PowerActionShutdown -> EWX_SHUTDOWN, PowerActionShutdownReset ->
EWX_SHUTDOWN | EWX_REBOOT, PowerActionShutdownOff -> EWX_SHUTDOWN | EWX_POWEROFF. Winlogon
then ends the session as for Start > Shut Down -- every program gets WM_QUERYENDSESSION, may
refuse, and the user may cancel -- and powers off when it has ended. Standby, hibernation, a
critical request (a battery running out) and a request with no one logged on go to winlogon's
own handler as before. Windows 2000's Power Options and its stored policy stay as they are
("Power off" is still what the button does, now with the programs asked), so nothing is
translated when the policy is written.

Validated on the lab machines (`test/powerbuttontest.c`, PWRBTN.EXE, pressed by the acceptance
harness): a window that refuses WM_QUERYENDSESSION keeps Windows running on XP SP3 and now on
Windows 2000 (both: "asked before shutdown", "shutdown cancelled when refused"); a second press
works the same (the kernel keeps no half-done action); Notepad with unsaved text gets its
"Do you want to save the changes?" on both; with nothing to save Windows 2000 is off nine
seconds after the press, the session ended in order.

### A16. Windows Vista's slim reader/writer locks, condition variables and one-time initialization -- DONE (Vista SP2's own code over the keyed events of A1, 2026-12-17)
`ntdll`: RtlInitializeSRWLock, RtlAcquireSRWLockExclusive / Shared, RtlReleaseSRWLockExclusive /
Shared, RtlTryAcquireSRWLockExclusive / Shared (Windows 7's exports), RtlUpdateClonedSRWLock,
RtlInitializeConditionVariable, RtlWakeConditionVariable, RtlWakeAllConditionVariable,
RtlSleepConditionVariableCS / SRW, RtlRunOnceInitialize / BeginInitialize / Complete /
ExecuteOnce (`modules/exntdll/exntdll_vistasync.c`). `kernel32`: SleepConditionVariableCS /
SRW, InitOnceBeginInitialize / Complete / ExecuteOnce (`modules/exkernel/exkernel_vistasync.c`)
and, as forwarders to ntdll's exactly as Vista's kernel32 has them, InitializeSRWLock,
AcquireSRWLockExclusive / Shared, ReleaseSRWLockExclusive / Shared, TryAcquireSRWLockExclusive /
Shared, InitializeConditionVariable, WakeConditionVariable, WakeAllConditionVariable and
InitOnceInitialize. Programs built for Vista and later import them from kernel32 -- Visual C++
2012+'s runtime and std::mutex, Chromium, every program using std::call_once -- and did not start
on Windows 2000.

**Where the code comes from.** Windows Vista SP2's ntdll.dll and kernel32.dll 6.0.6002.18005,
read instruction by instruction with Microsoft's symbols (downloaded from the symbol server):
RtlAcquireSRWLockExclusive 77F11122, RtlpWakeSRWLock 77EDA5EC, RtlpOptimizeSRWLockList 77F3B7D0,
RtlBackoff 77F05DA3, RtlpQueueWaitBlockToSRWLock 77F635DC, RtlpWakeConditionVariable 77F63068,
RtlpOptimizeConditionVariableWaitList 77F63190, RtlpWakeSingle 77F632BC, RtlRunOnce* 77EFB001..,
kernel32's SleepConditionVariableCS 77E867B9 and the InitOnce* wrappers. Every word keeps
Vista's layout bit for bit (an SRW lock: owned 1, waiters 2, waking 4, several shared owners 8,
the shared count or the newest wait block above; a condition variable: a pending-wake count of
0..7, the list lock 8, the newest wait block above; a run-once word: four states and the
context), and the protocol is Vista's: a thread that must wait builds a 16-byte-aligned wait
block on its own stack, links it into the word, tidies the list when it is the one that set the
"waking" bit, spins a little while another processor may hand it the lock -- 1024 rounds, none
when the PEB reports one processor (Vista's RtlpInitSRWLock) -- and otherwise parks on the keyed
event, keyed by its block's address. A condition variable's waiter bound to an SRW lock that is
held is moved straight onto that lock's list instead of being woken only to block again. A
release of a lock nobody holds raises STATUS_RESOURCE_NOT_OWNED as Vista does, and a misused
run-once word ends the process with its status (Vista's RtlReportCriticalFailure: an attached
debugger first gets "Critical error detected"; Windows 2000 has no error reporting service).

**The one difference: which keyed event.** Vista parks with NtWaitForKeyedEvent(NULL, ...):
its kernel takes a NULL handle as its one global keyed event. Windows XP's semantics -- A1,
ExNtdll's exports -- have no such handle (NULL is STATUS_INVALID_HANDLE, as XP answers), so
ExNtdll gives the Vista code the same rendezvous through two internal entry points,
ExNtdllWaitForProcessKeyedEvent / ExNtdllReleaseProcessKeyedEvent: one keyed event per process
that nothing names or closes -- the scope Vista's global keyed event has for one process. Two
improvements to A1's engine came with it: the spinlock over its queues now gives the processor
away after a short spin (a waiter of higher priority no longer spins while a preempted holder
cannot run on one processor), and a thread that cannot create its park event (no handle or TLS
slot left) still waits -- it stays queued and looks each millisecond whether it was paired --
instead of failing a wait that Vista's kernel never fails and its callers cannot take back.

**Layering.** ExKernel imports the five Rtl* routines it wraps from ExNtdll.dll by name, as
Vista's kernel32 imports them from ntdll: no lookup at the time of a call, so a first wait never
takes the loader lock (a thread waiting on a condition variable while another holds the loader
lock in a DllMain would otherwise deadlock). ExNtdll is built before ExKernel for this
(build/build.sh).

**Found on the way: Windows 2000's loader can unmap ExNtdll under a running ExKernel.** With
that import, every logoff on the test machine stopped at "mobsync.exe - Application Error: the
instruction at 0x5C0C47D8 referenced memory at 0x5C0C47D8" -- ExKernel's process-exit hook
calling ExNtdll's ExNtdllNoteLoaderShutdown in a Synchronization Manager whose ExNtdll was no
longer mapped. `test/pintest.c` (PINTEST.EXE, a user32 program, so the ExCompat resident loads
ExKernel from user32's start-up as in every Windows program) showed why: ExKernel's loader count
was 2 and ExNtdll's **0** -- Windows 2000's loader does not count the import of a DLL loaded from
a DllMain during process start-up -- so the next LoadLibrary / FreeLibrary pair on ExKernel or
ExNtdll unmapped ExNtdll while ExKernel stayed. (Before, ExKernel had loaded ExNtdll with
LoadLibraryW on first use, a reference it never released.) ExCore, ExNtdll and ExKernel hold
process-wide state and hand out routines the rest of the process keeps -- the vectored exception
handlers, the activation contexts, the keyed events threads are parked on, kernel32's loader
calls -- so each now pins itself at process attach, as Windows XP's
LdrAddRefDll(LDR_ADDREF_DLL_PIN) pins a module: its loader count becomes 0xFFFF, the count
Windows 2000's loader gives an executable's static imports and never lowers
(`ExCorePinModuleForProcessLifetime`, core/excore.c). PINTEST checks the three counts and that a
LoadLibrary / FreeLibrary pair leaves all three mapped and working.

**Validation.**
- *Against Vista's own ntdll, in the CPU emulator* (`test/host/exntdll_vistasync_vista_hosttest.py`):
  Vista SP2's ntdll.dll (the user's own file) and the shipped ExNtdll.dll side by side, 10,938
  states laid out in memory -- SRW locks with 0..4 waiters (tidied or not, exclusive or shared,
  spinning or parked, a woken head), condition variables with 0..5 waiters bound to SRW locks in
  every state, list locked or not, pending wakes 0..7, sleepers whose wait times out while other
  threads queue after them, wake them or hold the list, every run-once state with 0..3 waiters
  and every flag -- and each call compared: every byte of every word and wait block, every
  keyed-event call in order, the result, where it stopped; on one processor and on two. All
  identical. (The suite's mutation check: a changed wake rule, a wrong wake count, a wrong
  answer from the timed-out waiter's removal -- each is caught.)
- *Under many threads on the host* (`test/host/exntdll_vistasync_hosttest.py`): the real
  exntdll_keyedevent.c under a threaded Windows shim (32-bit, optimized, and under
  AddressSanitizer with stack-use-after-return: a waiter's block lives on its stack) and under
  ThreadSanitizer (over a pthread keyed event); exclusive owners never overlap, shared ones only
  with each other, producers and consumers lose no item, shared waiters follow a writer's
  generations, short timeouts race wakes, initializers race (one runs; two when the first
  fails), threads without a park event; with one processor's spin counts (pinned to one CPU) and
  with several. No failure, no sanitizer report.
- *On Windows 2000* (`test/vistasynctest.c`, VISTASYN.EXE): the names imported from kernel32 as a
  Vista program imports them, the words, results and last errors Vista gives, every InitOnce
  state, and threads racing every primitive. Installed by the setup as an upgrade, then on a new
  boot: 20 of 20 on two processors and 20 of 20 on one, alone and as three copies at once (every
  processor busy, three processes' keyed events); eight threads through 50,000 SRW sections each
  in 0.16 s on one processor, 1.5 to 10.8 s on two under TCG; no handle left behind. (The first
  run on two processors failed four checks with error 317 after a timeout: Windows 2000's
  RtlNtStatusToDosError has no entry for STATUS_TIMEOUT, which Vista's maps to ERROR_TIMEOUT;
  ExKernel sets ERROR_TIMEOUT itself, as Vista's kernel32 ends with it.) PINTEST.EXE: all three
  counts 0xFFFF before and after a LoadLibrary / FreeLibrary pair, the modules mapped and working;
  every power-down after it graceful, mobsync.exe no longer crashing at logoff.

---

### A17. SharedUserData->Cookie: the machine's pointer-encoding cookie -- DONE in KERNEL MODE (ExNtos.sys + ExNtdll, 2026-12-21)
`ntdll`: RtlEncodeSystemPointer / RtlDecodeSystemPointer over a cookie that is the same in every
process (`modules/exntos/exntos_cookie.c`, `modules/exntdll/exntdll.c`), and the augmented ntdll
now exports Windows XP SP2's four pointer routines by name (RtlEncodePointer, RtlDecodePointer,
RtlEncodeSystemPointer, RtlDecodeSystemPointer -> ExNtdll).

**Why it needs the kernel.** Windows XP SP2 added pointer encoding: RtlEncodePointer mixes a pointer
with its own process's cookie, RtlEncodeSystemPointer with KUSER_SHARED_DATA.Cookie -- read-only at
0x7FFE0330 in every process, written by the kernel at 0xFFDF0330 -- so that a pointer encoded in one
process decodes in another. Windows Vista's kernel32 relies on that: it stores a program's
application-recovery callback encoded with RtlEncodeSystemPointer in the program's own memory, and
GetApplicationRecoveryCallback, given another process's handle, decodes it with its own view of the
same cookie (B21). Windows 2000's kernel has no such word -- its KUSER_SHARED_DATA ends before 0x330,
and none of its kernels (uniprocessor and multiprocessor, SP4 and Update Rollup 1), win32k, ntdll or
kernel32 reads or writes it -- and user mode cannot write that page. ExNtdll used a second cookie of
its own process for the System forms, so values round-tripped within one process only.

**What the kernels do, and what ExNtos.sys does.** Windows XP SP3's ntoskrnl (5.1.2600.5512, the
ProcessCookie path of NtQueryInformationProcess, 0x4E7AB8) and Windows Vista SP2's (6.0.6002.18005,
0x617AFF) set the word once, from KeQuerySystemTime, per-processor KPRCB counters, a stack address
and (Vista) the time-stamp counter, XORed, stored with a LOCK CMPXCHG from zero and, in Vista,
repeated while it is still zero; it never changes before the next restart. ExNtos.sys does the same
at load -- system start, before the first user-mode program -- from the system time, the interrupt
time, the tick count, RDTSC where Windows 2000's own kernel reports it (ProcessorFeatures[8]), the
current thread and process and a stack address. A word already set is kept; stopping the driver
leaves it (values encoded with it live on in the running processes). Vista's encoding is kept:
`ROR(pointer XOR cookie, cookie & 31)` (ntdll 77EF8B18 / 77F09BA6; Windows XP's is a plain XOR, and
both sides of every value on this machine use the same one).

**ExNtdll takes the word when it loads into a process** and keeps it for the process's life, so
everything one process encodes and decodes uses one cookie; where the word is still zero (the driver
not running, or a process that started before the driver was first started without a restart) the
System forms fall back to a second cookie of that process.

**Validation.** WERTEST's `cookie` check (the word set, RtlEncodeSystemPointer equal to Vista's
formula over it, the round trip) and `crossprocess` (another process's recovery callback decoded
here) on the Windows 2000 VM after an upgrade through ExWrapperSetup; the ExNtdll host tests
(12,848 / 10,948 / 2,032 / 24,742 / 123,086 checks) and the ExNtos host tests unchanged.

### A18. The NUMA classes of NtQuerySystemInformation (SystemNumaProcessorMap 55, SystemNumaAvailableMemory 60) -- DONE in KERNEL MODE (ExNtos.sys + ntdll routine, 2026-12-21)
Windows XP's kernel32 NUMA functions (GetNumaHighestNodeNumber, GetNumaProcessorNode,
GetNumaNodeProcessorMask, GetNumaAvailableMemoryNode, GetNumaProcessorMap, GetNumaAvailableMemory) are
thin wrappers over two classes of NtQuerySystemInformation that Windows 2000's kernel does not have
(STATUS_INVALID_INFO_CLASS). ExWrapper answered them in user mode -- first in ExKernel from
GetSystemInfo / GlobalMemoryStatus, then in ExNtdll's own NtQuerySystemInformation -- so only programs
that called ExWrapper's modules saw them; a program asking ntdll directly did not.

**What Windows XP's kernel does** (ntoskrnl 5.1.2600.5512: NtQuerySystemInformation 004A4C36,
ExpQueryNumaProcessorMap 0056F3A8, ExpQueryNumaAvailableMemory 0056F419): the buffer is probed for
writing, aligned to 4, and ReturnLength too; *ReturnLength is set to 0 first, then to the length the
helper reports, also when it fails, all inside the service's exception handler. Each helper answers
STATUS_INFO_LENGTH_MISMATCH below 4 bytes; writes HighestNodeNumber = KeNumberNodes - 1; and, when at
least 8 bytes were given, one 8-byte value per node for as many nodes as fit (`(Length - 8) / 8`, at
most KeNumberNodes) -- the node's active-processor mask (the uniprocessor kernel's constant 1), or its
free memory in bytes (MmAvailablePages shifted by the page size) -- reporting `8 + 8 * nodes`, or 4
when no node fit. The word at offset 4 is never written.

**What ExWrapper does.** ExNtos.sys answers both classes through its device (`exntos_numa.c`, served
by the same NtQuerySystemInformation routine of the augmented ntdll as classes 5, 57 and 64 -- A8, A12):
the same probes, lengths and statuses, for the one node of every Windows 2000 machine (Windows 2000's
kernel has no NUMA nodes): KeQueryActiveProcessors() and Windows 2000's own count of available pages
(SystemPerformanceInformation). kernel32's NUMA functions are Windows XP SP3's code over ntdll's
export (`exkernel_numa.c`: GetNumaHighestNodeNumber 7C860D49, GetNumaProcessorNode 7C860D94 --
a processor of 32 or more ERROR_INVALID_PARAMETER, the node's bit read sign-extended as XP's `cdq`
does --, GetNumaNodeProcessorMask 7C860E21, GetNumaAvailableMemoryNode 7C860F12, GetNumaProcessorMap
7C860E86 and GetNumaAvailableMemory 7C860ECC, which clear the caller's buffer first). ExNtdll's own
NtQuerySystemInformation keeps only class 0x49 for GetLogicalProcessorInformation.

**Validation.** XPK32T.EXE's `numa-*` checks: both classes with lengths 0, 3, 4, 7, 8, 15, 16, 17 and
0x88 (ReturnLength 0, 0, 4, 4, 4, 4, 16, 16, 16, the statuses and the words written), a misaligned
buffer (STATUS_DATATYPE_MISALIGNMENT), every kernel32 function and its refusals, NumaVirtualQueryNode
over four pages -- the same answers on Windows XP SP3 and on Windows 2000 with ExWrapper, on one
processor and on two.

### A19. Windows XP's kernel exports, for drivers built for Windows XP -- DONE in KERNEL MODE (ExNtos.sys, 2026-12-22)
A kernel driver names the kernel routines it calls in its import table and the loader binds each name when it
loads the driver (MiResolveImageReferences): one name the kernel does not export and the driver does not load
(STATUS_DRIVER_ENTRYPOINT_NOT_FOUND). Windows XP's HTTP driver, http.sys -- the kernel half of the HTTP Server API
the .NET Framework's WCF registration and every HTTP Server API program use -- imports 25 routines Windows 2000
does not export.

**How** (`modules/exntos/exntos_exports.c`). ExNtos.sys builds, for the kernel and for the HAL, a complete export
directory in nonpaged pool -- every export the module has, at its own ordinal and address, plus the new names, the
name table sorted for the loader's binary search -- and points the module's in-memory header at it
(DataDirectory[EXPORT], one aligned word written with the processor's write protection lifted for that store; a
loader on another processor sees the old directory or the new one). The loader and MmGetSystemRoutineAddress read
the directory through the header each time, so drivers loaded afterwards bind to the new names. Nothing on disk
changes; a name the running module already exports keeps its own ("native wins").

**What, each Windows XP SP3's code** (ntoskrnl / halmacpi 5.1.2600.5512, read with their symbols):
- **push locks** -- ExfAcquirePushLockExclusive / Shared, ExfReleasePushLock (`exntos_pushlock.c`). The lock word is
  a contract with the driver's own inline code (XP's layout: waiting bit 0, exclusive bit 1, shared count from bit
  2; the uncontended paths are one compare-exchange inside the driver): XP's wait block on the waiter's stack, its
  walk of the waiters at release, its wake rules (the oldest exclusive waiter, or the run of oldest shared ones),
  KeSetEventBoostPriority.
- **in-stack queued spin locks** -- KeAcquire/ReleaseInStackQueuedSpinLock (HAL), the AtDpcLevel / FromDpcLevel
  pair (kernel) (`exntos_queuedlock.c`): XP's multiprocessor queue (exchange onto the lock word, spin on one's own
  entry, hand-over to the next); on one processor XP's uniprocessor forms (only the IRQL) -- chosen when the driver
  starts from what the running HAL and kernel do with their own spin locks, so each half follows its own module.
- KeFlushQueuedDpcs, KeGetRecommendedSharedDataAlignment, PsChargeProcessPoolQuota, ExfInterlockedCompareExchange64,
  _aulldvrm (`exntos_xpkernel.c`); PsGetCurrentProcess / PsGetCurrentThread and InterlockedPush / PopEntrySList --
  second names in XP of routines Windows 2000 exports, published as those routines.
- **the kernel-mode WMI consumer** -- IoWMIOpenBlock, IoWMIQueryAllData, IoWMISetNotificationCallback
  (`exntos_wmi.c`): XP's data-block object (an object type of its own, "WmiDataBlock"), its argument rules and
  answers (STATUS_WMI_GUID_NOT_FOUND for a block nobody registered unless opened for events, the 0x48-byte minimum,
  STATUS_BUFFER_TOO_SMALL with the size needed). Windows 2000's WMI registration lives in its WMI service, not in
  its kernel, so the kernel asks ExSvcHost (`modules/exsvchost/exsvchost_wmibridge.c`, the "WMI bridge",
  `include/exwmibridge.h`) and the service asks Windows 2000's WMI with advapi32's WMI calls; events come back the
  same way to the callback at PASSIVE_LEVEL in a system worker thread.
- the 16 **IPv4 / IPv6 text routines** (RtlIpv4StringToAddressA/W, ...ToStringA/W, the Ex forms and the IPv6
  ones): Windows XP's code, the same source (`modules/exntdll/exntdll_iptext.c`) built into ntdll and the kernel as
  on Windows XP.

**Validation.** `test/xpkexportstest.c` + `test/xpkexportstest_driver.c` (XPKTEST.EXE / XPKTEST.SYS): a driver that
imports Windows XP's names, loaded as a demand-start service, checks each routine (push-lock contention across
threads, queued-lock hand-over and the lock word for the running processor count, the WMI routines against a
WMI provider of its own -- instance names, event delivery, the unregistered block) and the memory condition events
(A20). Windows XP SP3: 72 of 72; Windows 2000 SP4 + Update Rollup 1 + ExWrapper (upgrade acceptance run #86): the
same 72 of 72, the same INFO answers. With A21's routines the same test holds 181 checks: 181 of 181 on Windows XP
SP3 and on Windows 2000 (2026-12-23); with A29's debug-print family 196 checks, 196 of 196 on both (2026-12-24).

### A20. The memory condition events (\KernelObjects\LowMemoryCondition, HighMemoryCondition) -- DONE in KERNEL MODE (ExNtos.sys, 2026-12-22)
Windows XP's memory manager creates them at boot (MiInitializeMemoryEvents) and keeps them current;
kernel32's CreateMemoryResourceNotification opens them, and so does Windows XP's http.sys in its DriverEntry
(UlInitializeScavengerThread: ZwOpenEvent of \KernelObjects\LowMemoryCondition) -- without them it refuses to load,
and "net start HTTP" answered "System error 3" (STATUS_OBJECT_PATH_NOT_FOUND). ExNtos.sys now does what XP's kernel
does (`modules/exntos/exntos_memevents.c`): the permanent \KernelObjects directory (Administrators and SYSTEM
DIRECTORY_ALL_ACCESS, Everyone traverse and query), the two notification events (OBJ_PERMANENT, Administrators and
SYSTEM full access, Everyone SYNCHRONIZE and QUERY_STATE), XP's thresholds -- the low mark from the physical memory
(400 pages, doubled from 16 MB of RAM, then +1/32 of the pages above 128 MB and +1/128 above 1 GB, at most 64 MB),
the high mark three times it, both replaceable by LowMemoryThreshold / HighMemoryThreshold (MB) under Memory
Management --, and XP's rule for them (low signalled while the available pages are at or below the low mark, high
while at or above the high mark, an event changed only when its state is wrong), kept by a system thread every
250 ms. ExKernel's CreateMemoryResourceNotification and QueryMemoryResourceNotification open and read XP's names;
ExSvcHost's earlier user-mode copy of the events is gone. Validation: XPKTEST's memcond checks (the kernel opens
both, kernel32's functions create, query and wait on them) -- Windows XP SP3 and Windows 2000 alike.

### A21. Windows XP's kernel exports for Kaspersky Anti-Virus 2019's drivers (and every driver built for XP) -- DONE in KERNEL MODE (ExNtos.sys, 2026-12-23)
Kaspersky Anti-Virus 2019 (19.0.0.1088) installs its Windows XP drivers (the `_NT501` builds) on Windows 2000:
the file system filter `klif` (mklif.sys, a filter manager minifilter -- Windows 2000 SP4's Update Rollup 1 has the
filter manager), its core library `klflt`, the hooking driver `klhk`, the disk and backup filters, the TDI filters
and the network packet filter. Between them they import 76 kernel routines Windows 2000 does not export; A19's
mechanism then published 101 names in all (98 in the kernel, 2 in the HAL, 1 in ks.sys) -- 106 with A29's five --,
each Windows XP SP3's code or Windows XP's behaviour built on Windows 2000's own:

- **AVL generic tables** (11: RtlInitializeGenericTableAvl ... RtlIsGenericTableEmptyAvl, the Full forms):
  Windows XP's algorithm -- balance factors, the sentinel, promotion and rebalancing, the ordered walk of
  RtlGetElementGenericTableAvl, the restart key of the splay-free enumeration -- one source for ntdll and the
  kernel (`modules/exntdll/exntdll_avltable.c`, as the IPv4 / IPv6 text routines).
- **RtlRandomEx, RtlHashUnicodeString, _vsnwprintf** (`modules/exntdll/exntdll_rtlshared.c`,
  `exntdll_crtprint.c`, `core/exformat.c` without floating point in the kernel): RtlRandomEx's 32-bit wrapping
  arithmetic and XP's constant table, the X65599 hash with its upcase rule and XP's argument checks, the run-time
  library's counted-string formats (%Z, %wZ) and its truncation rule (-1).
- **RtlGetVersion** (the service pack from the registry's record, the suite and product type from the shared user
  data), **RtlSetBit / RtlClearBit / RtlTestBit** (`exntos_xprtl.c`).
- **Run-down protection** (8: ExInitializeRundownProtection ... ExWaitForRundownProtectionRelease,
  `exntos_rundown.c`): XP's word (references counted in steps of two, bit 0 the run-down), the waiter's block on
  the stack and its event.
- **Process and thread accessors** (PsGetProcessPeb, ...SectionBaseAddress, ...Win32Process, ...CreateTimeQuadPart,
  ...InheritedFromUniqueProcessId, ...ExitStatus, ...SessionId, PsGetCurrentProcessSessionId, PsGetThreadId,
  ...ProcessId, ...Teb, ...Win32Thread, ...SessionId, PsGetCurrentThreadStackBase / Limit, KeIsAttachedProcess,
  KeAreApcsDisabled, PsDereferencePrimaryToken / ImpersonationToken, SeTokenObjectType; PsIsSystemThread,
  PsGetThreadProcess, PsGetCurrentThreadPreviousMode as Windows 2000's own second names) -- Windows 2000's EPROCESS
  and KTHREAD fields (`exntos_layout.h`, each offset read from the code of the Windows 2000 routine that uses it and
  checked on the running system at start: the System process's and the start-up thread's known values);
  **PsRemoveLoadImageNotifyRoutine / PsRemoveCreateThreadNotifyRoutine**: the kernel's notify arrays found from
  PsSetLoadImageNotifyRoutine / PsSetCreateThreadNotifyRoutine's code, the slot emptied with a compare-exchange
  and the count lowered, STATUS_PROCEDURE_NOT_FOUND for a routine not registered (`exntos_psaccess.c`). A name
  whose field or array is not found as expected is withheld (listed in the service key's `WithheldExports`).
- **ObCloseHandle / ObSetHandleAttributes** (`exntos_obhandles.c`): XP's previous-mode rules (a user-mode caller
  never closes or changes a kernel handle; a kernel-mode close of a handle protected from close stops the system
  with INVALID_KERNEL_HANDLE, 0x93, as XP's ObpCloseHandleTableEntry does).
- **ZwQueryInformationThread** (`exntos_services.c`): the service entered from kernel mode as Windows 2000's own Zw
  stubs enter services, its number read from ntdll's stub (on first need since A22).
- **PsGetContextThread / PsSetContextThread** (`exntos_threadctx.c`): XP's PspGetSetContextSpecialApc (the trap
  frame XP chooses -- the thread's current one for a kernel-mode request, else its base user-mode frame -- the
  calling thread directly at APC_LEVEL, any other through a special kernel APC) over Windows 2000's own
  PspGetContext / PspSetContext, found inside its NtGetContextThread (on first need since A22); Windows 2000's
  NtGetContextThread itself cannot serve a kernel caller (it probes the CONTEXT as a user address whatever the
  previous mode).
- **MmProtectMdlSystemAddress, MmAdvanceMdl** (`exntos_xpmemory.c`): XP's PTE edit in Windows 2000's page tables
  (standard and PAE), XP's statuses; the pages MmAdvanceMdl gives up unlocked as MmUnlockPages unlocks them.
- **MmPrefetchPages** (`exntos_prefetch.c`): the wanted pages of a file's existing data or image section read into
  memory by the memory manager's own fault path -- a section object on the section, views mapped in the System
  process, each page touched, the views unmapped, the pages on the standby list as XP's prefetch leaves them;
  only from a thread that holds no file system lock (PASSIVE_LEVEL, normal kernel APCs enabled, no top-level IRP),
  as making a section object takes the file's lock, which XP's paging reads do not.
- **Cancel-safe IRP queues** (IoCsqInitialize, IoCsqInsertIrp, IoCsqRemoveIrp, IoCsqRemoveNextIrp,
  `exntos_csq.c`): XP's IopCsqCancelRoutine and context rules.
- **Registry callbacks** (CmRegisterCallback, CmUnRegisterCallback, `exntos_regcallback.c`): XP's slots,
  cookies, run-down references and recursion check; the notifications from where XP's kernel sends them -- the
  nine registry services (their entries in the kernel's service table pointed, at the first registration, at
  entries that do XP's checks, references and captures in XP's order, notify, and run Windows 2000's service),
  the key object type's parse routine (pre- and post-create / open, with XP's arguments: the complete name, the
  address of the caller's object variable, the status) and its delete routine (RegNtKeyHandleClose).
- **KsGetObjectFromFileObject** in ks.sys (`exntos_ks.c`): the AVStream object behind a file object, at Windows
  2000's own offsets (read from its KsGetPinFromIrp); the library's table is extended when the kernel loads it
  (since A22: a load-image notification routine, see there -- at first ExNtos.sys loaded ks.sys at start through a
  volatile service key). The new table's relative addresses wrap around below a library loaded high in system
  space, as the loader's 32-bit additions expect.

**Validation.** XPKTEST (A19) checks every routine above against the same expectations on Windows XP SP3 and on
Windows 2000: the AVL tables (300 keys, deletions, both enumerations, the indexed walk), the run-down protection
with a holder thread, the Rtl routines (hash, random, formats, version), the accessors against the calling
program's own PEB, TEB, image base, ids and times, notify registration and removal, the handle rules, the thread
context of the calling thread and of another thread waiting in the kernel (read, changed, read back, restored),
the MDL protections and advance, the cancel-safe queues with a real IoCancelIrp, MmPrefetchPages on ntdll.dll, ks.sys
on an AVStream pin's chain, and the registry callbacks -- kernel-mode and user-mode (advapi32) operations each
notified once with its object and arguments, a value refused by the routine (STATUS_ACCESS_DENIED /
ERROR_ACCESS_DENIED, nothing written), the routine's own registry call not sent back to it, RegNtKeyHandleClose, and
nothing after the unregistration: 181 of 181 on both (2026-12-23).

OPEN for Kaspersky (later stages): its NDIS intermediate driver klim5 registers an NDIS 5.1 miniport
(characteristics 5.1, 0x7C bytes) and imports NdisIMNotifyPnPEvent, NdisGetPoolFromPacket and
NdisCancelSendPackets -- Windows 2000's NDIS 5.0 refuses the version, so NDIS 5.1 itself must come first. Its
boot-start drivers (kl1, cm_km, klbackupdisk), which the OS loader binds against the kernel's file, and its keyboard
and mouse class filters, which the kernel loads before any system-start driver: A22.

### A22. ExNtos.sys as a boot driver, and the boot drivers built for XP the OS loader leaves out -- DONE in KERNEL MODE (ExNtos.sys, 2026-12-23)
**Why.** The kernel binds a driver's imports when it loads it, so Windows XP's names (A19, A21) must be in its tables
before the first driver built for Windows XP is loaded. A system-start ExNtos.sys came too late for two kinds:

- **Plug and Play drivers of the devices found at boot.** IoInitSystem's IopInitializeSystemDrivers (5.0.2195.6717
  and .7045, read with REA's Ghidra) first processes the device tree -- AddDevice for every devnode found so far,
  loading its function driver and its filters -- and only then loads the system-start drivers group by group
  (ExNtos.sys in "System Reserved" among them). Kaspersky installs `klkbdflt` and `klmouflt` as the keyboard and
  mouse class upper filters (its `drvins32` adds them to the classes' UpperFilters); klkbdflt imports its core
  library `klflt`, which the kernel loads with it, and both import RtlGetVersion. A class filter that does not load
  fails the whole device stack: no keyboard, no mouse.
- **Boot-start drivers.** The OS loader (NTLDR) loads them and binds their imports against the kernel's and the
  HAL's files before the kernel runs; one that imports a name only Windows XP exports is left out (event 7026) --
  Kaspersky's `kl1` and `cm_km` (RtlGetVersion) and `klbackupdisk` (the AVL tables).

**Now.**

- **Boot start.** The installer registers "ExNtos" as SERVICE_BOOT_START in "System Reserved", the first group of
  ServiceGroupOrder (`exwrapsetup.c`, Section 10g; an upgrade moves an earlier installation's service with
  ChangeServiceConfigW): the OS loader loads it with the boot drivers and the kernel starts it first among them. The
  kernel loads no driver image itself before its boot drivers have started -- every image it loads afterwards
  (the Plug and Play drivers above, the system-start drivers, the libraries they import) finds the names.
  FIXED (2026-12-23): the upgrade's move failed ("ExNtos could not be made a boot driver of its load order group"
  in `wfptrust.log`), and an upgraded machine kept a system-start ExNtos.sys -- which Kaspersky's hooking driver
  `klhk` (system start, group "Port", loaded before the drivers of no group) then came before. Windows 2000's
  service controller, asked to make a service boot-start without a new image path, converts the path it has to
  one under \SystemRoot (RChangeServiceConfigW -> ScConvertToBootPathName, services.exe 5.0.2195.6700, read with
  its symbols), and that conversion knows absolute paths only: the relative path Windows writes for its own drivers
  (`System32\drivers\ExNtos.sys`) is refused, ERROR_INVALID_ENVIRONMENT. Given the path, the controller keeps it
  as it is (ScCanonDriverImagePath copies a relative path unchanged), so the upgrade now names it again; a refusal
  is logged with its error code. Checked on a Windows 2000 machine whose earlier installation had a system-start
  ExNtos: after the upgrade and the restart, Start 0 and Group "System Reserved".
- **What needs a file comes later.** DriverEntry runs before the boot volume can be read: the disk drivers and the
  boot file system are boot drivers started after it, and IopInitializeBootDrivers links the ARC names behind
  \SystemRoot (IopCreateArcNames, then IopMarkBootPartition) only after the boot drivers and their boot-driver
  reinitialization routines. DriverEntry does all that memory allows and publishes every name; the rest:
  - the service numbers in ntdll.dll (ZwQueryInformationThread, PsGetContextThread / PsSetContextThread through
    Windows 2000's NtGetContextThread, the registry callbacks' nine services) are read on first need, at
    PASSIVE_LEVEL (`exntos_services.c`, ExnEnsureSystemServicesKnown) -- by the first caller, always a driver the
    kernel loaded once the boot volume was there. What memory tells is still checked at start (the key type and the
    service table; KTHREAD.TrapFrame) and decides whether the names are published; a call that comes before the
    numbers can be read (a boot driver that looked the name up with MmGetSystemRoutineAddress) fails as XP's
    routine fails when it cannot do the work (STATUS_INSUFFICIENT_RESOURCES for CmRegisterCallback,
    STATUS_UNSUCCESSFUL for the context routines, STATUS_INVALID_SYSTEM_SERVICE for ZwQueryInformationThread);
  - **ks.sys's name is added when the kernel loads ks.sys** (`exntos_exports.c`): a load-image notification
    routine (PsSetLoadImageNotifyRoutine), which Windows 2000's MmLoadSystemImage calls for every kernel-mode image
    -- the libraries a driver imports included, which MiResolveImageReferences loads through MmLoadSystemImage --
    after the image is mapped and before the importing driver is bound, with the kernel's image loads serialized
    (MmSystemLoadLock). The routine reads ks.sys's image and writes its header word, nothing else; the names a
    library's own check withholds then are added to `WithheldExports` by a work item. ks.sys is loaded only when a
    driver needs it, as on Windows XP (no more volatile "ExNtosKs" service at start);
  - **the boot drivers built for Windows XP that the OS loader left out are started** (`exntos_bootdrivers.c`)
    from ExNtos.sys's driver reinitialization routine (IoRegisterDriverReinitialization): the kernel calls it once
    its system-start drivers are in -- IoInitSystem, after IopInitializeSystemDrivers, the first time it calls a
    boot driver back with the boot volume there -- and, for a driver started later (the installer), right after
    DriverEntry (IopLoadUnloadDriver). Every service that is boot-start, a kernel or file system driver, not
    loaded, whose image imports at least one name ExNtos.sys published in the kernel's or the HAL's table, nothing
    by ordinal from either, and all of whose kernel and HAL imports are exported now, is started with ZwLoadDriver
    in ServiceGroupOrder's order (drivers of no listed group last), the image path as the loader takes it (an NT
    path as it is, a relative one under \SystemRoot, none as \SystemRoot\System32\drivers\<name>.sys). The
    started services are listed in ExNtos's service key, value "StartedBootDrivers".
  - **Their boot-driver reinitialization routines run.** The kernel runs the IoRegisterBootDriverReinitialization
    list once, at the end of its boot drivers, and never again; once all candidates are started their packets are
    taken off the kernel's own list -- found from the code of Windows 2000's IoRegisterBootDriverReinitialization
    (`push <lock>`, `or [ecx+8], 20h`, `mov ecx, <list>` / `call ExfInterlockedInsertTailList`; both addresses
    checked to lie in the kernel's image) -- and run exactly as IopInitializeBootDrivers runs them (the driver's
    reinitialization count raised, DRVO_BOOTREINIT_REGISTERED cleared, the routine called with the count, the
    packet freed, until the list is empty); another driver's packets are put back as they were.
- **One PE file reader** (`exntos_peimage.c`: headers, section table, RVA to file offset, data directories) serves
  the service numbers and the boot drivers' import tables.
- `exntos_fastcall.c`'s account of when ntdll is mapped was corrected: PsLocateSystemDll maps it into the System
  process from IoInitSystem, between the boot and the system-start drivers (the setup still waits for smss's
  creation, as before).
- DELAYED_WORK_QUEUE (`exntos.h`) is now WORK_QUEUE_TYPE's DelayedWorkQueue (1); it was 0, CriticalWorkQueue (the
  WMI bridge's event delivery ran on the critical queue).

**Validation.** `test/xpbootdrivertest.c` (XPBOOTT.EXE with its driver XPBOOTP.SYS, which imports RtlGetVersion and
IoRegisterBootDriverReinitialization): "install" registers the driver as a boot-start service, the machine restarts,
"check" reads what the driver recorded in its service key -- its DriverEntry ran, the version RtlGetVersion gave,
its boot-driver reinitialization routine ran -- and whether ExNtos started it, then removes it. Windows XP SP3: the
OS loader starts it (version 5.1, the routine called; not listed by ExNtos), 3 of 3. Windows 2000 SP4 with Update
Rollup 1 and ExNtos.sys as a boot driver: the OS loader leaves it out, ExNtos.sys starts it from its reinitialization
routine (listed in "StartedBootDrivers"), RtlGetVersion gives 5.0, its boot-driver reinitialization routine is
called, 3 of 3. XPKTEST (A19, A21) on the same boot -- the registry callbacks, the thread contexts and
ZwQueryInformationThread with their service numbers read on first need, ks.sys's name added as the kernel loaded
ks.sys -- 181 of 181, as on Windows XP SP3 (2026-12-23).

### A23. Windows XP's contract for a WMI provider that registers a callback, for drivers built for Windows XP -- DONE in KERNEL MODE (ExNtos.sys, 2026-12-23)
**Why.** Kaspersky Anti-Virus 2019's installation stopped Windows 2000 a minute after it began:
PAGE_FAULT_IN_NONPAGED_AREA (0x50), reading 0xFFFFFFFE, the faulting instruction at 0xBEFE5E40 -- inside the data of
Kaspersky's hooking driver klhk.sys (Mini122326-01.dmp: the trap frame's eip and ecx both 0xBEFE5E40, the return
address in Windows 2000's WmipForwardWmiIrp, the stack through NtDeviceIoControlFile). 0xBEFE5E40 is klhk's
WPP_MAIN_CB, the provider block of its software tracing (WPP), which its DriverEntry registers with
`IoWMIRegistrationControl(&WPP_MAIN_CB, 0x80010001)` -- WMIREG_ACTION_REGISTER, WMIREG_FLAG_TRACE_PROVIDER,
WMIREG_FLAG_CALLBACK. The two kernels read a callback registration differently (both read with REA's Ghidra, XP's
with its symbols):

- Windows XP SP3 (WmipForwardWmiIrp 004C633D): the "device object" is the provider's block, whose first field is its
  WMIENTRY routine; WMI calls `(*(WMIENTRY *)Block)(ActionCode, DataPath, BufferSize, Buffer, Block, &Size)` and
  puts the status and Size in the IRP's IoStatus.
- Windows 2000 SP4 (WmipForwardWmiIrp 00515CD4; Update Rollup 1's the same): the "device object" is the routine,
  called with four arguments -- `((WMIENTRY)Block)(ActionCode, DataPath, BufferSize, Buffer)` -- so the first query
  of Windows 2000's WMI service ran the block as code.

Every driver built with WPP for Windows XP or later registers this way: of Kaspersky's Windows XP drivers, klhk,
mklif (klif), klflt, klbackupflt, klbackupdisk, klpd and kltdf. The kernels also differ in taking such a provider
down: Windows XP's WmipDeregisterDevice (004EB2D6) waits until every call already made to the provider has returned
(WmipWaitForIrpCompletion), callback providers included, so a driver may unload once its deregistration returns;
Windows 2000's (00516DB7) waits only for device providers. The action word itself both decode alike
(IoWMIRegistrationControl 004CFEDB / 00515326): the code once WMIREG_FLAG_CALLBACK and a trace provider's flag and
class are taken out, every action but REGISTER finding the registration by the pointer alone -- WPP deregisters
with WMIREG_ACTION_DEREGISTER and no flag.

**Now** (`modules/exntos/exntos_wmiprovider.c`). A driver built for Windows XP -- its image's subsystem version 5.1
or later; Windows 2000's own drivers say 5.0, and a driver built for Windows 2000 that registers a callback means
Windows 2000's contract -- has its import of IoWMIRegistrationControl bound to ExNtos.sys's: the import address
table entry the loader filled is pointed at it, for every driver loaded after ExNtos.sys from the load-image
notification of A22, and at DriverEntry for the drivers already in memory -- found through the IAT data directory and
read only where the kernel keeps the image mapped (a driver whose DriverEntry has run has lost its discardable INIT
section, where many keep their import descriptors: reading them stopped a VirtualBox machine when Setup started
ExNtos.sys, B42). Device registrations go to Windows
2000's routine as they are. A callback registration gets a record for the provider's block whose first bytes are a
stub Windows 2000 calls the way it calls a callback, and which calls the block's routine the way Windows XP calls
it, the block as its context; Windows 2000's WMI keeps the stub as the provider, and every later action on the
block -- REGISTER again, DEREGISTER, REREGISTER, UPDATE_GUIDS, BLOCK_IRPS, with or without WMIREG_FLAG_CALLBACK --
is passed on with the stub. Windows XP's deregistration guarantee is the record's: from the moment a deregistration
(or a reregistration) begins it refuses new calls -- STATUS_UNSUCCESSFUL, what Windows 2000's forwarder answers for
a provider being taken down -- and IoWMIRegistrationControl returns only once the calls already in the driver have
returned (counted around each call, both sides with interlocked operations; the wait outside the records' lock, as
Windows XP's is outside its registration mutex). A record stays for the life of the system (36 bytes of nonpaged
pool): a stub may still be called just after a deregistration -- the record refuses the call -- and a block
registered again finds its record again.

What Windows 2000 still does its own way: the Size the provider gives back reaches nobody. Windows 2000's forwarder
has no place for it, and its WMI service -- which asks a provider for its registration information through a
buffered device control (Windows XP's kernel asks while the provider registers, with IRP_MN_REGINFO_EX) -- is
answered with the IRP's Information, zero for a callback. So Windows 2000's WMI does not learn these providers'
GUIDs and no trace session can enable them; which is also what keeps them safe today: their WPP code calls Windows
XP's WmiTraceMessage and WmiQueryTraceInformation, looked up with MmGetSystemRoutineAddress, without checking for
NULL once a session enables it (klhk's trace call sites and its IRP_MN_ENABLE_EVENTS handler, read with capstone).
Both come together in A24.

**Validation.** `test/xpwmiprovidertest.c` (XPWMIT.EXE with its driver XPWMIP.SYS, linked as a driver built for
Windows XP, subsystem 5.01): the driver registers a WPP-style block with 0x80010001 -- its routine answers
IRP_MN_REGINFO and IRP_MN_REGINFO_EX with one traced control GUID, its first call takes three seconds -- and
deregisters from its unload routine with WMIREG_ACTION_DEREGISTER alone; the program starts the WMI driver
extensions service, loads the driver and stops it as soon as the first call has begun. Windows XP SP3: registered,
the routine called with the block as its context (first IRP_MN_REGINFO_EX, during the registration), the
deregistration STATUS_SUCCESS with no call left in the routine, 5 of 5. Windows 2000 SP4 with Update Rollup 1:
registered, the routine called by the WMI service (IRP_MN_REGINFO) with the block as its context, the unload begun
while that call was still running, the deregistration STATUS_SUCCESS only once it had returned, one call in all,
5 of 5 (2026-12-23). Kaspersky Anti-Virus 2019's installation: see HANDOFF/STATUS.md.

### A24. WPP software tracing of drivers built for Windows XP: WmiTraceMessage, WmiTraceMessageVa, WmiQueryTraceInformation -- OPEN (a later stage)
Windows XP's kernel exports the message-tracing routines its WPP drivers log with, and WPP's code built for XP
looks them up at run time (MmGetSystemRoutineAddress: PsGetVersion, WmiTraceMessage, WmiQueryTraceInformation,
EtwRegisterClassicProvider on Vista and later) and calls them without a NULL check once a trace session enables the
driver. Windows 2000 has no message tracing: its kernel writes classic events only (IoWMIWriteEvent ->
WmiTraceEvent, a full EVENT_TRACE_HEADER), its log buffers have no MESSAGE_TRACE_HEADER events, and its WMI service
never learns a callback provider's GUIDs (A23). To trace such a driver on Windows 2000 -- with the tools of the XP
DDK and support tools, tracelog / tracefmt and the driver's TMF files -- needs, together: the callback's Size
delivered to the IRP's Information (so the WMI service learns the provider's control GUIDs), WmiQueryTraceInformation
for the enable flags and level of a session's handle (TRACE_ENABLE_CONTEXT, which Windows 2000's EnableTrace encodes
as XP's does -- to be checked), and WmiTraceMessage / WmiTraceMessageVa writing Windows XP's message events into
Windows 2000's logger buffers (WmipReserveTraceBuffer is not exported: either the event written as a classic event
that tracefmt decodes, as WPP's Windows 2000 compatibility mode logs, or the logger's buffers reached as XP's
WmipTraceMessage reaches its own). Until all of it is there, A23 keeps such providers unknown to Windows 2000's WMI,
so no session can enable them.

### A25. Windows XP's rules for a Plug and Play driver built for Windows XP that the service control manager starts before any device uses it, and stops -- DONE in KERNEL MODE (ExNtos.sys, 2026-12-23)
A driver that sets an AddDevice routine is a Plug and Play driver. When the service control manager starts one with
NtLoadDriver before any device node names it, the two kernels decide differently once its DriverEntry succeeded
(read with REA's Ghidra, Windows XP's kernel with its symbols): Windows XP (IopLoadDriver 004CC599 ->
IopPnpDriverStarted 00433EE1) refuses only a driver that made no device object, has no enabled device instance and
registered no reinitialization routine (STATUS_PLUGPLAY_NO_DEVICE) and keeps every other one -- its devices are
started later as they appear. Windows 2000 (SP4 IopLoadDriver 004C0FFB; Update Rollup 1's the same) makes the same
test and then, once PnPInitialized, calls IopStartDriverDevices (004C2198): it starts the devices whose device node
names the driver (IopGetDriverDeviceList) and, when there are none, fails the load with STATUS_PLUGPLAY_NO_DEVICE --
the driver's unload routine runs, the image is unloaded and StartService answers ERROR_SERVICE_DISABLED (1058).
Kaspersky Anti-Virus 2019's klif sets AddDevice and makes its control device in DriverEntry; its installer starts
it before any volume uses it (traced with gdb on RU1: DriverEntry STATUS_SUCCESS with its device object, then
NtLoadDriver STATUS_PLUGPLAY_NO_DEVICE). ExNtos.sys (modules/exntos/exntos_driverload.c) finds IopLoadDriver's call
of IopStartDriverDevices in the running kernel by its code (push [ebp-4] / call IopDeleteLegacyKey / cmp byte
[PnPInitialized], bl / je / push [ebp-4] / call IopStartDriverDevices / mov esi, eax -- the same bytes in SP4's and
Rollup 1's four kernels), checks that the routine is the one meant (it tests the same PnPInitialized byte, then the
driver's AddDevice) and that the call is the only one, and points the call at ExnStartDriverDevicesXp: Windows
2000's routine starts the driver's devices as before, and STATUS_PLUGPLAY_NO_DEVICE becomes STATUS_SUCCESS for a
driver built for Windows XP (subsystem 5.1 or later) -- Windows XP's outcome; drivers built for Windows 2000 keep
Windows 2000's rule. IopStartDriverDevices has no other effect on that path (it frees its own list), so IopLoadDriver
goes on as for any driver that started. The call's operand is in the kernel's pageable code; the store is one 32-bit
store with the processor's write protection lifted for it, before any other driver loads. Nothing is changed when
the code is not found as expected; the ExNtos service value XpDriverLoadRule says which (1 in service, 0 not).
The stop is Windows XP's too: Windows XP's NtUnloadDriver (IopUnloadDriver 00459F08) refuses a driver that is not a
legacy driver (IopIsLegacyDriver 004CE2C6: no AddDevice and DRVO_LEGACY_DRIVER) with STATUS_INVALID_DEVICE_REQUEST
unless the Plug and Play manager unloads it -- a Plug and Play driver goes with its last device or at the restart;
Windows 2000's NtUnloadDriver (00492C52) has no such test and calls the unload routine. A driver XP never let be
stopped that way would run an unload path its vendor never ran (Kaspersky's uninstaller asks to stop klif and leaves
it for the restart when refused). ExNtos.sys points the kernel's service-table entry of NtUnloadDriver -- its number
read from the kernel's own ZwUnloadDriver stub and checked against the table's 4 bytes of arguments -- at a routine
that, for a caller with the load-driver privilege, finds the service's driver as Windows 2000 finds it (ObjectName,
or \Driver\ / \FileSystem\ by Type and the key's name) and answers STATUS_INVALID_DEVICE_REQUEST for a driver built
for Windows XP that is not a legacy driver; everything else goes to Windows 2000's NtUnloadDriver (ExNtos service
value XpDriverUnloadRule). The service control manager answers ControlService with ERROR_INVALID_SERVICE_CONTROL
(1052), as on Windows XP. **The Plug and Play manager's own unload passes** (2026-12-26, found with A31's HID test):
when a driver's last device has gone, Windows 2000's IopUnloadAttachedDriver calls ZwUnloadDriver and so comes
through the same table entry; the rule took it for a stop and every Plug and Play driver built for Windows XP stayed
in memory until the restart, together with the libraries it imports. Its call is now told by where it comes from:
a system call made in kernel mode pushes no stack pointer, so the word above the flags in the trap frame
(KTRAP_FRAME.HardwareEsp, through the running thread's KTHREAD.TrapFrame) is the return address of ZwUnloadDriver's
caller, and that lies in the kernel's image only for the Plug and Play manager. Tested by XPPNPT.EXE with XPPNPP.SYS (built for XP: starts, its DriverEntry ran, running,
its stop refused with 1052) and XPPNP0.SYS (built for 2000: refused, 1058) -- 4/4 on Windows 2000, and the same on
Windows XP SP3.

### A26. The settings a vendor's driver built for Windows XP offers for Windows 2000 -- Kaspersky's klif: SkipOsVersionChecks = 1, SysPatch = 0 -- DONE in KERNEL MODE (ExNtos.sys, 2026-12-23); klif's system service interception on Windows 2000 OPEN (vendor's refusal)
Kaspersky Anti-Virus 2019's file system filter klif (mklif.sys 15.1.115, built for Windows XP, subsystem 5.2) decides
for itself how it behaves on Windows 2000, with two switches of its own in its service's Parameters key (read with
REA's Ghidra; the configuration table maps each value name to a field of its settings):
- SkipOsVersionChecks: klif turns the kernel's version (PsGetVersion / RtlGetVersion) into flags of its own (2000 = 1,
  XP = 2, 2003 = 4, Vista = 8, ...) and its DriverEntry returns STATUS_DRIVER_BLOCKED (0xC000036C) unless the flags
  say XP or 2003 or this value is nonzero. Kaspersky's installer does not write it.
- SysPatch: Kaspersky's installer writes 1 on every system (msi_misc.dll, SetKlifParameters, unconditionally, with
  ProcHash = 1 and BootBlockEnabled = 1). With it, klif's start step 37 registers system service interceptions
  through klhk.sys (NtCreateSection, NtSetInformationToken, NtConnectPort, NtSecureConnectPort,
  NtRequestWaitReplyPort, NtReplyWaitReceivePort, the ALPC services of Vista, NtCreateThreadEx, ...) -- and refuses
  them when its flags say Windows 2000 (STATUS_UNSUCCESSFUL), although klhk reports them available. klif then takes
  its failure path, which ends with STATUS_SUCCESS: the driver stays loaded but inactive, and its cleanup frees its
  work-queue control handle (klflt.sys's WqDestroyControlHandle, from klif+0x9002f) without forgetting it. What
  klif still has registered keeps queueing work against the freed handle; klflt.sys's worker thread then releases a
  run-down reference inside freed nonpaged pool. Found on Windows 2000 RU1 with gdb: a write watchpoint on every free
  block of the per-processor 32-byte nonpaged lookaside list caught klflt.sys+0x10217 (its inline
  ExReleaseRundownProtection: lock cmpxchg, value - 2) writing into a free block -- the list link became a pointer
  two bytes short. The next allocations handed out misaligned blocks or followed garbage: the system hung in the
  kernel's SList pop (an endless page-fault retry) or stopped with 0x1E / 0xC5 in ExFreePoolWithTag (a 'Hal ' block
  of the IDE DMA path freed with a header of size 0). (For a later hunt with Driver Verifier: klflt asks for a
  zero-byte paged allocation during klif's start, which stops a verifier that checks klflt -- bug check 0xC4/0x00,
  on Windows XP as well.)
With SkipOsVersionChecks = 1 and SysPatch = 0 -- Kaspersky's own configuration without system service interception,
the one klif's code accepts on Windows 2000 -- klif's start completes all 43 steps (state flags without the failure
bit), its minifilter attaches to every volume (fltmc: KLIF, 3 instances, altitude 320400) and the pool stays intact.
ExNtos.sys (modules/exntos/exntos_drivercompat.c) writes these values from the kernel's load-image notification,
after the image is mapped and before its DriverEntry runs, into the Parameters key of each driver service whose
ImagePath names the image -- every time the driver loads, whatever an installer or an update wrote since. An entry of
its table applies only to an image built for Windows XP or later whose version resource names the vendor (CompanyName
contains "Kaspersky Lab") and the driver (InternalName "klif"), and only for a value whose name the image itself
contains (UTF-16) -- a driver that reads the switch. A value already right is left alone; the values in force are
recorded in the ExNtos service value DriverSettings ("service\value=data" strings). Tested by XPDRVST.EXE with
XPDRVSP.SYS, ExWrapper's own probe driver named in the same table (Win2000DevCommunity / XpDrvSettingsProbe): its
DriverEntry finds ProbeSwitchOn = 1 and ProbeSwitchOff = 0 although "the installer" left 0 and 1; a third switch of the
table whose name the image does not contain stays unwritten; an unrelated value stays as it was.
OPEN: klif's system service interceptions (part of Kaspersky's self-defense and activity monitoring) do not run on
Windows 2000 -- klif refuses them there by its own version test. Having them would mean giving klif Windows XP's
version answer, which would send it down every path it reserves for Windows XP; not done. A boot-start Kaspersky
driver (loaded by the OS loader before ExNtos.sys) would not be reached; klif is a system-start driver. Where the
product stops for good on Windows 2000, and why: A28.

### A27. Windows XP's information classes for the kernel's own callers -- NtQuerySystemInformation 55 / 57 / 60 / 64 and NtQueryInformationProcess 27 from kernel mode -- DONE in KERNEL MODE (ExNtos.sys, 2026-12-23)
ExNtos.sys answered the classes Windows XP's kernel has and Windows 2000's lacks -- SystemNumaProcessorMap (55),
SystemExtendedProcessInformation (57), SystemNumaAvailableMemory (60), SystemExtendedHandleInformation (64),
ProcessImageFileName (27) -- for programs only: the augmented ntdll reroutes its exports to \Device\ExNtos (A8, A13,
A14). A driver calls the kernel's ZwQuerySystemInformation / ZwQueryInformationProcess, which enter the services
through the kernel's own service table, where Windows 2000's routines answer STATUS_INVALID_INFO_CLASS. Kaspersky's
drivers built for XP ask exactly these: klflt.sys learns the processes already running when it starts from class 57,
klif reads image names with class 27. Without them klif knew none of the processes started before it and refused
them as clients of its communication port (STATUS_SYSTEM_IMAGE_BAD_SIGNATURE 0xC00002D1, which Windows 2000's ntdll
does not map: Win32 error 317) -- traced with gdb in klif's connection handler: the client process "not found".
Kaspersky's installer, whose custom-action process predates klif's start, could not connect to the driver it had just
started and rolled back (1603, "Can't establish connection to the driver"). ExNtos.sys (exntos_queryservices.c) points
the kernel's service-table entries of NtQuerySystemInformation and NtQueryInformationProcess -- numbers read from the
kernel's own exported Zw stubs, each entry checked to be the exported Nt routine -- at routines that answer those
classes with exntos_procinfo.c's, exntos_numa.c's and exntos_handleinfo.c's code (each Windows XP SP3's) for every
caller, its mode as the kernel's service has it (no probing for a kernel-mode caller), and pass every other class to
Windows 2000's routines. In DriverEntry, before the kernel loads its first driver. Class 5 stays Windows 2000's for
these callers (class 57 is built from Windows 2000's class 5, taken with ZwQuerySystemInformation); programs keep
getting Windows XP's class 5 through ntdll's routine. ExNtos service value XpQueryServices (1 in service). Tested by
XPKTEST.EXE's kernel-mode checks: class 57 sized by ReturnLength and holding the program's own process with its
threads' kernel stacks, class 27 naming the program's image, class 55 one node with every processor -- the same
answers as Windows XP SP3's own kernel. With it klif finds the installer's process; why it still refuses it: A28.

### A28. Kaspersky Anti-Virus 2019 on Windows 2000: Kaspersky's own drivers track no thread there and refuse their system service interception -- NOT POSSIBLE without changing Kaspersky's drivers (2026-12-23)
With A25, A26 and A27 klif starts and knows every process, and the installer's CheckDriverAvailable custom action
still could not connect to it ("DriverConnection failed for: \Device\HarddiskVolume1\...\msi_misc.dll", 0x8007201B
-- klif's 0xC000029A -- and the installation rolled back, 1603). The same package (19.0.0.1088) installs on Windows XP
SP3 once the .NET Framework 4 is there (setup exit code 0, klif running), so both systems were traced with gdb in
klif's connection handler (klif+0xAF440) and in what it calls (REA's Ghidra for the code):
- klif admits a client it trusts: a process of its own list (AVP.EXE, AVPSUS.EXE, AVPUI.EXE, AVPIA.EXE, KLDW.EXE,
  KAVREMOVER.EXE, KLKLEANER.EXE, KLTOOLS.EXE) started by a trusted parent and holding SeTcbPrivilege -- or, inside a
  Windows Installer process (msiexec.exe started by msiexec.exe or winlogon.exe, command line "* -EMBEDDING *" or
  "* /V"), a calling thread whose start address lies in a module signed by Kaspersky.
- Windows XP: the installer's custom-action process is such a Windows Installer process; the calling thread's start
  address (0x6A927AC7) lies in msi_misc.dll, klif verifies that module's signature, the connection is admitted.
- Windows 2000: the process is classified the same way, but klflt.sys knows no thread at all -- PstLookupByTidThread
  answers STATUS_NOT_FOUND. klflt's thread-creation notification (klflt+0xA274; the kernel calls it, it holds the
  first of Windows 2000's eight slots) finds the new thread's ETHREAD by walking its process's thread list with each
  system's structure offsets -- Windows XP's (EPROCESS.ThreadListHead +0x190, ETHREAD.ThreadListEntry +0x22C,
  Cid.UniqueThread +0x1F0) and Windows Server 2003 SP1's / SP2's -- and reads the start address from Windows XP's
  ETHREAD (+0x228, +0x224). For any other system both answer "not supported": klflt's own version flags for Windows
  2000 SP4 are 0x00800001 (read in the running driver), and every thread created during the installation came back
  0xC00000BB. No thread record, no start address -- the installer is refused.
- Kaspersky's own processes (avp.exe, the product's service) are judged only from klif's interception of
  NtCreateProcess and NtCreateProcessEx, which is part of the system service interception klif refuses on Windows 2000
  by its own version test (A26: "(flags & 0xFE) == 0" -- STATUS_UNSUCCESSFUL). Past the installation, avp.exe could
  not connect to klif either.
Both are Kaspersky's decisions inside its drivers: the structure layouts of Windows XP and Windows Server 2003, which
Windows 2000's kernel does not have (its EPROCESS and ETHREAD are laid out differently), and a refusal written for
Windows 2000. No kernel routine is missing -- nothing Windows XP has and Windows 2000 lacks would change either; making
them work means changing Kaspersky's drivers (on disk or in memory), which ExWrapper does not do. Not done. What
ExWrapper gives Kaspersky Anti-Virus 2019 on Windows 2000 is a clean end: the installer rolls back (1603) and takes
the product away again (no Kaspersky service running, no product folder left), with no bug check -- A26 keeps klif
off the failure path that corrupted the pool.
Kaspersky's products that support Windows 2000 themselves (Kaspersky Anti-Virus 6.0 for Windows Workstations names
Windows 2000 Professional SP3 or later) are the way to run Kaspersky there.

### A29. Windows XP's filtered kernel debug print for drivers: DbgPrintEx, vDbgPrintEx, vDbgPrintExWithPrefix, DbgQueryDebugFilterState, DbgSetDebugFilterState -- DONE in KERNEL MODE (ExNtos.sys, 2026-12-24)
Adobe Drive CS4's file system driver (ADFS.SYS, service `adfs`, SERVICE_AUTO_START) imports the kernel's DbgPrintEx,
which Windows 2000 does not export; the service controller reported ERROR_PROC_NOT_FOUND (127) for it at every
start. Windows XP's routines (ntoskrnl 5.1.2600.5512, read with its symbols): DbgPrintEx (cdecl) and vDbgPrintEx
reach vDbgPrintExWithPrefix (0x00427F84), which filters a call whose component id is not -1 through the kernel's
debug-print filter (only an exact FALSE from NtQueryDebugFilterState's answer skips the text, which then returns
STATUS_SUCCESS), formats prefix and text into a 512-byte buffer under __try (an exception's code is the answer),
marks an overflow by a full buffer whose last character is a new-line, and hands the text to the kernel debugger
through DebugPrint -- STATUS_BREAKPOINT from it breaks in (DbgBreakPointWithStatus(1)) and answers 0.
DbgQueryDebugFilterState and DbgSetDebugFilterState are the kernel's NtQueryDebugFilterState /
NtSetDebugFilterState for drivers (the previous mode decides the privilege check).

`modules/exntos/exntos_dbgprint.c`: the five routines, published by ExNtos.sys's export rebuilding (A19), with
Windows XP's order of steps; the filter is ExNtos.sys's own copy of Windows XP's (E3, `exntos_debugfilter.c`), and
the text goes out through Windows 2000's own DbgPrint("%.*s") -- Windows 2000's DebugPrint hands the debugger a
counted string where Windows XP passes buffer, length, component and level, so the text, not the call, is what
the two kernels' debuggers receive alike. Without a kernel debugger the answer is the debug service's own: 1 on
both systems (the service number left in EAX), which is why the test compares each answer with DbgPrint's on the
same machine.

**Validation.** XPKTEST (A19): eleven dbgprint checks -- the filter's answers for the error level, the info level
and an id past the table (STATUS_INVALID_PARAMETER_1), setting and clearing a level from a system thread, the
printed, prefixed, too long, filtered and unreadable-format calls -- Windows XP SP3 196 of 196, Windows 2000 + ExWrapper
196 of 196. ADFS.SYS: `SVC adfs state=1 exit=127` before, `state=4 exit=0` (running) after the upgrade's restart.

### A30. Windows XP's rule that a process's activation contexts come before the Known DLLs -- DONE in KERNEL MODE + ExKernel (2026-12-24)
**Symptom.** Every program whose manifest asks for Common Controls 6.0 -- nearly every program of the XP years:
Office 2010, Adobe Creative Suite 4, ... -- got Windows 2000's comctl32.dll 5.81 even with the Common Controls 6.0
assembly in the WinSxS store (B2, `tools/xp_winsxs_payload.py`). Adobe's ExtendScript Toolkit CS4 stopped at
startup (B37): its ScriptUI tree view takes its font right after it is made, and 5.81's tree view asks the parent
for the edit control's brush (WM_CTLCOLOREDIT) already then, before the Toolkit's widget exists; 6.0's asks only
when it paints (CC6TEST's treeview-setfont check).

**Cause.** comctl32.dll is a Known DLL on Windows 2000 -- shell32.dll and comdlg32.dll, both Known DLLs, import
it, and smss.exe makes every Known DLL's static imports Known DLLs too -- and Windows 2000's loader (LdrpMapDll)
maps a Known DLL from its section in \KnownDlls for every name without a path, before it looks at any search
path. ExKernel's CreateProcess layer (B2) gives a new process its assemblies by putting their directories first in
its DLL search path; for a Known DLL that path is never read. Windows XP's smss.exe makes the same Known DLLs
(\KnownDlls holds COMCTL32.dll on XP SP3 too -- both lists were read on the machines with a probe of the object
directory); Windows XP's loader asks the activation contexts first (LdrpLoadImportModule / LdrpLoadDll ->
RtlDosApplyFileIsolationRedirection_Ustr: the thread's active context, else the process default context
CreateProcess built from the manifest, else the system default) and looks in \KnownDlls only for a name no
context redirected.

**Fix.** The kernel service NtOpenSection -- the call Windows 2000's loader asks \KnownDlls with
(RootDirectory = the directory handle it opened at process start, ObjectName = the DLL's name) -- is pointed at
ExNtos.sys (`modules/exntos/exntos_knowndlls.c`; the service-table entry, as A27's query services, its number read
from the kernel's ZwOpenSection stub and checked against the table). The creating process, inside CreateProcess
(ExKernel, `modules/exkernel/exsxs_loader.c`: kernel32's NtCreateProcess is interposed in memory for the new
process's handle, its RtlCreateProcessParameters for the rest), builds the new process's application context and
names to \Device\ExNtos (IOCTL_EXNTOS_SET_KNOWN_DLL_REDIRECTIONS, `include/exknowndlls.h`) every DLL its
application context -- then the system default, in Windows XP's order -- redirects to a file outside the system
directory that is a Known DLL on the machine (a section \KnownDlls\<name> exists), and puts that file's
directory into the new process's search path. For that process, and that process only, a section opened relative
to the \KnownDlls directory under one of those names is STATUS_OBJECT_NAME_NOT_FOUND -- what the loader gets for
any name that is not a Known DLL -- so its loader searches the path and maps the assembly's file. Every other
Known DLL keeps its section; every other process and every other open goes to Windows 2000's NtOpenSection
unchanged; a creator may name at most eight. The names go with the process: the record holds a reference on the
process object, so no other process can be found at its address while the record exists and the calling process
alone selects it; it goes when the process ends (the kernel's process notification, matched by the id the
record's own process object carries by then), when the creator names the process again, and once nothing but the
record holds the process -- a CreateProcess that failed before the first thread, for which Windows 2000 sends no
notification at all. Windows 2000 gives a process its id only when its first thread is created (PspCreateThread),
after ExKernel names it: a first version that keyed the records by the id read at naming time found nothing for any
process ExKernel had named -- the guest's kernel memory, read over QEMU's gdb stub, showed every such record with
id 0 -- while KDLLTEST, which names its child after CreateProcess, passed.
Only a caller that may already write to the new process's memory can name its redirections (the handle must grant
PROCESS_VM_WRITE). ExSpoof, which has no user32 and so no ExCompat, asks ExKernel for the same layer before it
creates its target (`modules/exspoof/exspoof.c`): Adobe's update installer, started through it, had got 5.81 for
its own imports and 6.0 besides for a later LoadLibrary -- two copies, as no Windows gives such a program.

**Windows 2000 adaptation, stated plainly.** The rule follows the contexts a process starts with (its application
manifest's and the system default). Windows XP also honours a context a thread activates later, or a DLL's own
manifest, for a Known DLL loaded under it; on Windows 2000 a process holds one module per base name (B2), and the
copy loaded first serves the whole process.

**Validation.** `test/knowndlltest.c` (KDLLTEST.EXE, in the acceptance run; kernel32 only, so ExWrapper's own
CreateProcess layer is not part of it): a suspended child named with comctl32.dll gets "not found" for it in any
case of letters and still opens shell32.dll and the section by its full name; an unnamed child opens all four; a
child named and then given no names opens its section again; a handle without PROCESS_VM_WRITE, nine names and a
short request are refused -- 11 of 11 on Windows 2000 + ExWrapper (on Windows XP the rule is the loader's own and
the test reports the device as absent). CC6TEST (Common Controls 6.0 through the manifest): comctl32 6.0 from the
assembly's WinSxS folder, SysLink, no brush request at WM_SETFONT -- the same answers as Windows XP SP3. ExtendScript
Toolkit CS4 starts, its data browser lists Photoshop's and Bridge's objects, and a script runs ("Result: 42");
Photoshop CS4, Bridge CS4, Device Central CS4 and After Effects CS4 run with comctl32 6.0 loaded from WinSxS.
Upgrade acceptance #109: KDLLTEST 11/11, CC6TEST 7/7, CC5TEST 5/5, XPKTEST 196/196 and the ten Office 2010
applications started. With Common Controls 6.0 in the store two more things now happen as on Windows XP: Internet
Explorer 6's components (urlmon, shlwapi, shdocvw, browseui, wininet, ...) load it through their own manifests
(resource 123, shlwapi's SHFusion functions) -- now that kernel32 has CreateActCtxW -- in a process that otherwise
uses 5.81, and ExUxTheme's DrawThemeIcon finds it as Windows XP's uxtheme does (UXTHEME's handle-draw-icon: XP's
E_HANDLE where 6.0 can be loaded). 6.0 is linked for 0x773D0000, inside Windows 2000's own activeds.dll
(0x773B0000-0x773DF000; msasn1.dll sits at 0x77430000), so it is relocated where those are loaded -- Microsoft's
files are never rebased, and IMGBASE reports such a module as INFO with the Windows 2000 DLL that holds its address.

### A31. Every name BlackWingCat's extended kernel adds to Windows 2000 -- given with Windows XP's own code, in the kernel and in the driver libraries -- DONE in KERNEL MODE (ExNtos.sys, 2026-12-26)
BlackWingCat's "Windows 2000 Extended Kernel" (KB979683 v16e2: replaced ntoskrnl/ntkrnlmp/ntkrnlpa/ntkrpamp, eight
HALs, ndis, scsiport, videoprt, hidclass, acpi, atapi, mup, and XP's own wdmaud/drmk) adds names drivers built for
Windows XP import. Only the **list of names** was taken from his package (an export-table comparison of each file
with Windows 2000 SP4 + Update Rollup 1's own, done in the lab; nothing of his code is used or shipped): every
routine is written here from Windows XP SP3's own code (5.1.2600.5512, read with its symbols), over Windows 2000's
structures read from Windows 2000's own code, published by ExNtos.sys's export tables (A19).

**The list and what each became:**
- **ntoskrnl, 89 names** (82 of them Windows XP's; 7 Nt names Windows XP does not export, only their Zw names):
  46 were already given (A19, A21, A27, A29). The other 43, new here:
  - HalExamineMBR, IoAssignDriveLetters, IoReadPartitionTable, IoSetPartitionInformation, IoWritePartitionTable
    (`exntos_partition.c`): Windows XP exports the routines the HAL dispatch table holds; Windows 2000 has them only
    behind HAL_DISPATCH (version 1+: +14h..+24h), so each name is a FASTCALL jump through Windows 2000's own table --
    the routine a filter put there runs, as on XP.
  - IoSetCompletionRoutineEx, IoFreeErrorLogEntry, IoQueryFileDosDeviceName (`exntos_xpio.c`): XP's unload-safe
    completion block ('IoUs': the device referenced around the routine); the entry given back under Windows 2000's
    own error-log lock and counter (read from IoAllocateErrorLogEntry's code: KeRaiseIrqlToDpcLevel / KfAcquireSpinLock
    and the one-page limit "cmp [counter], 1000h"); the DOS name as XP's IopQueryNameInternal builds it
    (IoVolumeDeviceToDosName, the network redirector's "\", the file name without the file lock for a synchronous
    file object, as Windows 2000's IopGetFileName gets it).
  - IoSetStartIoAttributes (`exntos_startio.c`): XP's deferred and non-cancelable StartIo -- IoStartPacket,
    IoStartNextPacket[ByKey] are XP's (StartIoCount / StartIoKey / StartIoFlags kept per device in a side record,
    since Windows 2000's DEVOBJ_EXTENSION has no room for them) and are bound in place of Windows 2000's for a
    driver built for XP that imports IoSetStartIoAttributes (in-memory import rebinding, as A23); IoDeleteDevice
    drops the record.
  - KeRegisterBugCheckReasonCallback / KeDeregisterBugCheckReasonCallback (`exntos_bugcheckreason.c`): XP's record
    (state, checksum, reason); the reason-1 callbacks run at the bug check as XP's KiInvokeBugCheckEntryCallbacks
    runs them (from a callback of Windows 2000's own list). Reasons 2 and 3 are kept registered: Windows 2000's dump
    writer has no secondary-data or dump-I/O step to call them from (a later stage).
  - CcMdlWriteAbort (`exntos_cachemdl.c`): XP's code -- the MDLs unlocked and freed, the shared cache map's open
    count dropped and the map moved to the dirty list with a lazy-write scan scheduled, under Windows 2000's own
    master lock, all read from CcMdlWriteComplete's worker.
  - ExGetCurrentProcessorCpuUsage, ExGetCurrentProcessorCounts, _alldvrm, _alloca_probe (`exntos_xpkernel.c`); the
    processor's counts from Windows 2000's KPRCB (kernel / user / the idle thread's time, checked against
    NtQuerySystemInformation's processor-performance class when the driver starts).
  - RtlMapSecurityErrorToNtStatus (`exntos_xprtl.c`), RtlEnumerateGenericTableLikeADirectory (ExNtdll's, which
    Windows XP's kernel exports too), PsGetProcessSecurityPort / PsSetProcessSecurityPort (`exntos_psaccess.c`:
    Windows 2000's EPROCESS +22Ch; Windows 2000 dereferences a port there at the process's exit where XP keeps a
    sentinel -- noted at the routine).
  - ZwCreateJobObject, ZwOpenJobObject, ZwAssignProcessToJobObject, ZwQueryInformationJobObject,
    ZwSetInformationJobObject, ZwTerminateJobObject, ZwQueryFullAttributesFile, and the seven Nt names of the same
    services plus NtOpenThread, NtOpenThreadToken, NtQueryInformationThread (`exntos_xpservices.c`,
    `exntos_services.c`): the service numbers read from ntdll.dll's stubs, the Zw names entering the service
    through int 2Eh (previous mode kernel), the Nt names Windows 2000's own service routines.
  - NtOpenProcessTokenEx / ZwOpenProcessTokenEx, NtOpenThreadTokenEx / ZwOpenThreadTokenEx, SeFilterToken,
    ObSetSecurityObjectByPointer (`exntos_xpservices.c`): XP's code (only OBJ_KERNEL_HANDLE among the handle
    attributes, STATUS_INVALID_PARAMETER otherwise; a kernel handle for a thread's token opened in the System
    process; the filtered token made by Windows 2000's own NtFilterToken; the object's security method called with
    Windows 2000's eight arguments).
- **The HALs, 2 names**: KeAcquireInStackQueuedSpinLock / KeReleaseInStackQueuedSpinLock -- given since A19.
- **ndis.sys, 5 names** (`exntos_ndis.c`): NdisSetTimerEx (the context, then Windows 2000's own NdisSetTimer, which
  is XP's second step), NdisPacketSize (Windows 2000's own packet-pool stride, its constant read from the pool
  allocator's code: there are no packet stacks on Windows 2000), NdisMGetDmaAlignment (the miniport's DMA adapter at
  the offset NdisMAllocateSharedMemory tests), NdisQueryPendingIOCount (XP's count over Windows 2000's miniport open:
  its lock +20h, closing flag, references +24h; the address-family references Windows XP counts apart are counted
  from the opens' family lists under the miniport's lock -- a family still opening counts as I/O until its call
  manager completes it), NdisDeregisterTdiCallBack (the two words NdisRegisterTdiCallBack sets, read from its code).
- **scsiport.sys, 2 names**: PortNotification (XP's second name of ScsiPortNotification) and
  ScsiPortQuerySystemTime (XP forwards it to KeQuerySystemTime).
- **videoprt.sys, 24 names** (`exntos_videoprt.c`, `exntos_dualview.c`), plus VideoPortDeleteSpinLock,
  VideoPortPutDmaAdapter, VideoPortStartDma and VideoPortCheckForDeviceExistance (XP's forwarder) that go with them,
  and XP's VideoPortGetVersion and VideoPortGetAssociatedDeviceID -- pool, spin locks, events (XP's
  quirk kept: a signaled event starts at state 2), buffers, the DMA adapter and common buffers, the performance
  counter and time, the registry flush, the bug check 0xEA callback (XP's checks; Windows 2000 never stops with 0xEA),
  and the device search (Windows 2000's pci.sys has no PCI_DEVICE_PRESENT_INTERFACE, so the question is answered as
  that interface answers it, from every bus's configuration space through the HAL, by XP's matching rules). The
  routines that read the device read Windows 2000's video port extension (the 228h bytes in front of the
  HwDeviceExtension), its layout checked against VideoPortGetBusData's, VideoPortSetRegistryParameters' and
  VideoPortGetDeviceBase's code, each call against the device objects.
  VideoPortCreateSecondaryDisplay is XP's DualView: see "One adapter, two displays" below. With all of this the
  twelve display drivers on the Windows XP CD that Windows 2000 could not load for a missing name have every import
  (ATI ati2mtaa, atimpab, atimpae, atiragem; Matrox g200m, g400m, mgaum; S3 s3savmxm; SiS sis300ip, sisgrp; Trident
  trid3dm, tridxpm). Not given, and imported by none of the CD's drivers: the six names of XP's own watchdog and
  crash reports (VideoPortDbgReportCreate / SecondaryData / Complete, VpNotifyEaData, VideoPortNotification,
  PortNotification).
- **hidclass.sys, 3 names** (`exntos_hidclass.c`, 2026-12-26): HidNotifyPresence, DllInitialize, DllUnload -- see
  "The HID class driver" below.
- acpi.sys, atapi.sys and mup.sys add no names (changed code only); wdmaud.sys, wdmaud.drv and drmk.sys are Windows
  XP's own files in his package -- not taken.

**The HID class driver -- a device that is absent and present again while it stays plugged in.** A HID minidriver
built for Windows XP says with HidNotifyPresence(DeviceObject, FALSE) that its cordless device has gone; the device's
collections -- the device objects programs open -- then leave the system as if it had been unplugged, and
HidNotifyPresence(DeviceObject, TRUE) brings them back. Windows 2000's hidclass.sys creates a device's collections once
and keeps them until the device is removed, so the name alone is worth nothing: `exntos_hidclass.c` stands between
Plug and Play and hidclass.sys for the devices of the minidrivers that import the name (their HidRegisterMinidriver is
bound to it in memory, `exntos_imports.c`; no other HID driver is touched) and gives them Windows XP's collections
over Windows 2000's structures: the BusRelations query answers none while the device is absent; the departed device
objects let go of the class collection they shared (interface off, pending reads completed with Windows XP's error,
buffers freed, open handles moved aside) and are deleted at REMOVE_DEVICE, once the last handle is closed; new ones
with system-given names take their places while the old handles may still be open. Requests on a stale handle answer
ERROR_DEVICE_NOT_CONNECTED, as on Windows XP. DllInitialize and DllUnload are Windows XP's too: hidclass.sys leaves
memory with its last minidriver -- Windows 2000's was never written to be unloaded, so its work items and power
requests, whose routines are its own code, are counted while they are out, and it is kept while there is one.
What reading and testing both systems showed on the way:
- *Collections that are not ready.* Windows 2000's hidclass.sys prepares a collection's structures when that
  collection starts, without having cleared them before; a report that comes for the other one meanwhile goes through
  an uninitialized pointer. With a polled device the first stress run stopped in hidclass.sys+2B4Ah that way. All
  class collections are now prepared before the first starts, by hidclass.sys's own routines, and a polled device's
  collections are polled one by one as they start, as on Windows XP.
- *Handles that outlive the device.* hidclass.sys marks its pointer to the device object as freed when the device is
  removed; a handle closed later was not recognized as one of this file's devices. They are now known by their
  device extension.
- *Windows XP's own flaws are not copied.* Windows XP SP3 keeps a collection's device object for ever when its last
  handle is closed after the device has come back, one more when such a handle outlives the device, and a whole new
  set at every query while the device is absent; and it hangs (a timer initialized while it runs) with a polled device
  of more than one collection. All seen with the test on Windows XP itself; here nothing is left over.

  Every offset (some sixty) and every internal routine used is found in and checked against the running hidclass.sys's
  code before the names are published; on another build they are withheld. **Tested** by XPHIDT.EXE with XPHIDP.SYS
  (`test/xphidpresencetest*.c`), a virtual HID device of our own: 156/156 on Windows 2000 SP4 + Update Rollup 1 and
  the same answers on Windows XP SP3 (85/85, run by run where XP's flaws keep its driver loaded) -- identity and
  reports, absence and return, reads waiting at that moment, several generations of stale handles closed in any order,
  the drivers unloaded and loaded again, one collection, a polled device, a failing AddDevice, a device absent from the
  start, the presence toggled without waiting, removal while absent -- and the stress runs: six threads that open,
  read, write, set features, cancel and close while a seventh changes the presence at random (810 changes in 90 seconds):
  no wrong report, no device object and no pool block left over (counted by tag), also under Driver Verifier on
  ExNtos.sys, hidclass.sys and the minidriver.

**One adapter, two displays -- Windows XP's DualView** (`exntos_dualview.c`, `exntos_displaychange.c`, 2026-12-26). A
display miniport built for Windows XP calls VideoPortCreateSecondaryDisplay for each further output of its adapter and
gets another HwDeviceExtension: Windows then has one more display, with modes, a place on the desktop and requests of
its own, while the miniport still drives a single piece of hardware. The name alone is worth nothing here either; it
takes both sides of the system.
- *The video port's side.* The new display is a device object of the miniport's driver object, `\Device\Video<n>` with
  its link `DISPLAY<n+1>`, its entry in the device map and a key of its own (`Device<k>`), filled at its first start
  with the adapter's values but not with the adapter's mode and place. Its extension begins as Windows 2000's video port
  has it (the 228h bytes that lead to the adapter's data), so that every routine of videoprt.sys works with its
  HwDeviceExtension; the requests to it are answered as Windows XP's video port answers them. The counter of
  `\Device\Video<n>`, the dispatch entries and every offset are read from the running videoprt.sys's code.
- *win32k.sys's side.* The displays of such an adapter share a graphics processor and a memory, so a change of the
  desktop that adds or takes away one of them has to change them all. Windows XP's win32k.sys tells the miniport of the
  new division (IOCTL_VIDEO_SWITCH_DUALVIEW), reads the mode lists again, turns all of them off, sets each up anew and
  turns the former ones on again when the change fails; Windows 2000's changes one display after the other as if each
  were hardware of its own. ExNtos.sys binds two imports of win32k.sys in memory when it is loaded -- two registry
  reads: the one with which a change begins and the one with which it comes to a display -- and from there takes Windows
  XP's steps in Windows XP's order with win32k.sys's own routines. These are found by following win32k.sys's code
  through its jumps from the place of the read, which recognizes 5.0.2195.7034 and Service Pack 4's own 5.0.2195.6708,
  whose code lies in quite another order. Windows 2000 also paints a display that leaves the desktop black and turns it
  off once the new ones are there, on hardware that is no longer that display's: both end in ExNtos.sys while the
  display is off (nine times in one run of the test).
- *What such a miniport relies on besides*: Windows XP's VIDEO_HW_INITIALIZATION_DATA (54h bytes; Windows 2000 refuses
  it), subkeys in the names of registry parameters, VideoPortCompleteDma, which is another routine on Windows XP than
  the one of that name on Windows 2000, and all of Windows XP's names through VideoPortGetProcAddress. Only miniports
  that import a name Windows 2000's videoprt.sys does not have get any of this; a display driver that runs on Windows
  2000 by itself sees no difference, and neither does win32k.sys as long as no adapter has a second display.
- *Windows XP's own flaws are not copied.* Windows XP SP3 stops with a blue screen when an adapter whose HwFindAdapter
  failed after it had made a second display is started again, and when a display with DualView refuses its mode. After
  a change that fails, it leaves the former displays in a state in which nothing can be drawn on them and the miniport
  with the division of the failed change. Under stress it now and then draws on a display that is off. All seen with
  the test on Windows XP itself; here each of these works.
- *Differences that stay*: Windows 2000 publishes no device interface for display adapters, for this one neither;
  VIDEO_DUALVIEW_REMOVABLE has no effect (Windows XP keeps such a display from being the primary one); a program that
  adds a single display by its name, without a change of the whole desktop after it, is told that nothing had to be
  changed instead of DISP_CHANGE_FAILED -- on both systems the display comes with the next change of the desktop, which
  is what the Display control panel makes.

  **Tested** by XPDVT.EXE (`test/xpdualviewtest.c`) with a miniport of our own for QEMU's bochs-display, built for
  Windows XP (XPDVP.SYS), and a display driver that takes part in the drawing and reports a drawing on a display that
  is off (XPDVD.DLL). The desktop is extended over the adapter's display, the second one and both, moved, given modes
  only one of them has, brought to these displays alone and back; displays refuse their modes; each time programs must
  see the right part of the desktop, the picture must be on its own display only, and the miniport must have been told
  before the old modes go and all of them must be gone before the first new one comes. Windows 2000 SP4 + Update
  Rollup 1: 34/34 at the start, 273/273 on the desktop; Windows XP SP3, the reference: 32/32 and 242/242 (without the
  refused modes). Changes that win32k.sys gives up, forced with the kernel debugger: 102/102. Under stress -- the desktop
  changed at random, every eighth time with a display that refuses its mode, while threads draw on all of it: 638
  changes in six minutes, none failed, no pool block left over; 407 under Driver Verifier on ExNtos.sys, videoprt.sys
  and the miniport, 648 with ExNtos.sys's own memory requests failing at random, 333 on two processors, 520 on the
  machine the installer upgraded (acceptance #119, whose uninstall check is clean).
  Driver Verifier found two things. VideoPortGetAssociatedDeviceID first asked MmIsAddressValid about a structure in
  paged pool, which says no while it is paged out; it now needs nonpaged data only. And Windows 2000's own videoprt.sys
  maps a display's memory before it asks for the 32-byte record of the mapping: when just that request fails, the
  mapping is lost for ever (Windows XP asks first). With requests failing at random this uses up the system's address
  space for mappings, until no display can be set up any more; Windows itself keeps running.
  A driver of the Windows XP CD, ATI's Rage 128 driver ati2mtaa.sys, was started on Windows 2000 with the card as QEMU
  emulates it: its imports are bound, its initialization data accepted, it claims and maps the card's resources and
  reads its BIOS, each service it calls succeeds; then its own check of the chip rejects the emulation, which is
  incomplete. No real card with two outputs was at hand.

**Found while testing -- forwarded exports.** The libraries forward some of their names to the kernel or the HAL
(videoprt's VideoPortZeroMemory / MoveMemory / CompareMemory / StallExecution, ndis's NdisEqualString and five
more, scsiport's 25 port routines): such an entry's address is the text "NTOSKRNL.RtlZeroMemory", and the loader
knows it for a forwarder only because it lies inside the export directory's extent (DataDirectory[EXPORT]). The
first build moved the libraries' directories to pool and left those texts behind, outside the new extent: the
loader bound Windows 2000's own display driver's VideoPortZeroMemory to the text itself, the driver jumped into it
and Windows 2000 stopped at its first boot after the upgrade (KMODE_EXCEPTION_NOT_HANDLED in videoprt.sys's export
names, then a fault in the bug check path and a triple fault, which QEMU 8.2's TCG turns into an assertion of its
own). Found with QEMU's interrupt log (the first fault with a stack pointer odd by three) and the guest debugger
(the faulting address inside VIDEOPRT.SYS's export names). Now the texts are copied right behind the new
directory, inside the extent kept, and every forwarded entry -- and a second name of one -- points at its copy
(`exntos_exports.c`, ForwarderBytes); a module whose texts would not fit keeps its own table. Neither the kernel
nor the HAL forwards anything, which is why the kernel's and the HAL's tables never showed it. XPKTST2.SYS checks
that VideoPortMoveMemory, NdisEqualString and ScsiPortReadPortUchar are bound to RtlMoveMemory,
RtlEqualUnicodeString and READ_PORT_UCHAR.

**Found while testing -- an exception handler's registers.** NtOpenProcessTokenEx called from a user-mode thread
with a kernel address for the handle stopped Windows 2000 with KMODE_EXCEPTION_NOT_HANDLED: the probe's handler
stored the exception code through the `status` pointer, which the compiler had kept in a register before the
probe -- a handler runs with the function's frame restored, not its registers, so the store went to address 0.
Found with the guest debugger on KeBugCheckEx (the code address in the bug check's arguments, its instructions
read back from the guest). The handlers now only set volatile locals and the work is done after them
(`exntos_xpservices.c` ProbeUserHandle, `exntos_videoprt.c` VideoPortLockBuffer), and every ExNtos.sys object's
handlers were checked for a register used before it is loaded again (none other).

The driver libraries' names are published like ks.sys's (A21): at ExNtos.sys's start for a library already loaded
(ndis.sys and scsiport.sys are usually loaded by the OS loader), and from the load-image notification when the
kernel loads one later (videoprt.sys with the first display driver, scsiport.sys with a driver that imports it).
A routine whose Windows 2000 structures were not found in the library's code is withheld (registry value
WithheldExports, as A19).

**Verified** with XPKTEST.EXE's second driver XPKTST2.SYS (`test/xpkexportstest2_driver.c`), which imports these
names by name from ntoskrnl.exe, HAL.dll, NDIS.SYS, SCSIPORT.SYS and VIDEOPRT.SYS and is linked as a driver built for
XP: on Windows XP SP3 (the reference) XPKTEST.EXE's RESULT pass=283 fail=0 (XPKTST2.SYS: 82 checks pass, the
seven Nt names Windows XP lacks looked up and found absent there); on Windows 2000 SP4 + Rollup 1, upgraded with
this package through ExWrapperSetup and restarted, RESULT pass=291 fail=0 (XPKTST2.SYS: 90 checks pass -- the
same answers as XP SP3 for every check both run, plus the seven Nt names). The upgraded machine was then
uninstalled with the installed uninstaller (rc 0, "ExWrapper was removed") and restarted: Windows 2000 started and
logged on, ExNtos.sys and %ProgramFiles%\ExWrapper were gone.

### A32. IDE drives that are not there: Windows XP's search of an IDE channel -- DONE in KERNEL MODE (ExNtos.sys, 2026-12-27)
Windows 2000 spent most of the time between the boot loader and its first program waiting for hard disks and CD-ROM
drives that the machine does not have: 9.6 seconds with a disk on one IDE channel and a CD-ROM drive on the other, with
ExWrapper and without it. Windows XP needs 1 to 2 for the same. Found by asking, every few milliseconds of the start and
without a debugger, what the kernel's first thread waits for (its stack, read through the emulator's monitor; machine
time, as in "The logon waits only for what it needs" below): the port driver atapi.sys, once per channel.

**What it waits for.** An IDE channel takes two drives. The driver asks both for their IDENTIFY data; a slave that is
not there does not answer, and only time tells. Windows 2000's atapi.sys (5.0.2195.6699) and Windows XP SP3's
(5.1.2600.5512, read with its public symbols) are the same driver with three differences, each worth a second or two of the
driver's own once-a-second clock (IdePortTickHandler):

| Step of a search with no slave | Windows 2000 | Windows XP SP3 |
|---|---|---|
| "is the channel empty?" (IdePortChannelEmptyQuick) | always answered with the next second | at once when the drive is ready |
| the slave's IDENTIFY (AtapiDetectDevice) | 3 seconds | 3 seconds once, then 1: SlaveDeviceDetectionTimeout in the channel's registry key |
| after the time limit (IdeTimeoutSynchronized) | the channel is held for a second, as after a reset | nothing was reset, no hold |

An administrator can give Windows XP other limits with the same registry value and MasterDeviceDetectionTimeout (the
master has 10 seconds), and in Safe Mode every drive has its full time.

**What ExNtos.sys does** (`modules/exntos/exntos_idesearch.c`). The driver itself is not changed, on the disk or in
memory. Seven entries of its import address table lead to ExNtos.sys, set before the driver runs for the first time:
IoInitializeTimer shows the driver's once-a-second routine, IoQueueWorkItem the beginning of a search (which the driver
runs on a worker thread), IofCallDriver its commands, and in KeWaitForSingleObject, where the search waits for one of the
two commands of the table, the once-a-second routine is called where Windows XP would not wait any longer -- a second
passes for the driver, and it does what it always does then. RtlQueryRegistryValues and RtlWriteRegistryValue show the
channel's registry key, where Windows XP's two values are read and the slave's is learned; KeStallExecutionProcessor tells
that a drive was busy, and then Windows 2000's patience stays. Only documented structures are used (IRP,
SCSI_REQUEST_BLOCK, DEVICE_OBJECT), nothing of the driver's own data, so any build of Windows 2000's atapi.sys is served;
the copy that writes crash dumps and the hibernation file (dump_atapi.sys) is left alone, and so is an atapi.sys built for
Windows XP, which has all this itself.

It is more careful than Windows XP in two places. Windows XP's "1 second" ends with the next tick of the driver's clock, so
that it is anything between nothing and a second; here the drive always has the whole second. And Windows XP keeps the
short limit for good; here it is taken back as soon as a slave answers, or is still busy when its time is up, so that a
drive that is there always has its three seconds.

In Safe Mode (without networking) nothing is replaced: should a machine ever have trouble with its drives, Safe Mode
starts with Windows 2000's own search. Setup learns for the restart it asks for (exwrapsetup.c Section 10g): where Windows
2000's own record of its last search (MasterDeviceType, SlaveDeviceType) says "a master, no slave", it writes the value the
driver would write after the next search. The uninstall takes the learned values away.

**Measured** in machine time, the wait for drives before the first program (QEMU's IDE controller; a real one behaves the
same, the time is the driver's own clock):

| Drives of the two channels | Windows 2000 | first start with ExWrapper | every later start |
|---|---|---|---|
| a disk on the first, a CD-ROM drive on the second | 9.6 s | 5.6 s | **2.1 s** |
| two disks on the first, a CD-ROM drive on the second | -- | -- | **1.0 s** |

The first program (smss.exe) is then waited for after 5.6 seconds instead of 13.2 (first row). After Setup the first start
is as quick as the later ones. `test/idesearchtest.c` (IDESRCHT.EXE) searches every channel of the running machine again and times it:

| Milliseconds of one search | Windows XP SP3 | Windows 2000 with ExWrapper | Windows 2000 (its own driver's pace) |
|---|---|---|---|
| slave missing, nothing learned yet | 2140 | 2344 to 3015 | 4578 to 4750 |
| slave missing, learned | 828 | 1015 | 4828 |
| limit 2 seconds given by the administrator | 1906 | 2016 to 2031 | 4922 |
| master and slave there | 32 | 47 to 63 | -- |

**Tested** with every arrangement of drives the emulator has: a disk alone on a channel, two disks, a disk and a CD-ROM
drive as its slave, a CD-ROM drive as master, as the only drive and as slave without a master, an empty channel, four
drives. In each, the drives found are the same before and after; the learned value of a slave that is there is gone; and
searches of both channels for 20 to 60 seconds, the system disk's among them, while two threads write files past the cache,
read them back and compare them, change nothing. The same after hibernation, with Driver Verifier watching ExNtos.sys (special
pool, IRQL checks, I/O verification) and in the acceptance run. When Driver Verifier watches atapi.sys itself, the driver's
imports lead to the verifier; ExNtos.sys then finds none of its seven, changes nothing, and the search takes Windows 2000's
time. In Safe Mode the import table was read in the running machine: untouched.
IDESRCHT passes 14 of 14 on two processors, on a machine the package was installed on over an older one; 12 of 12 after a
new installation, where Setup had written the learned value for both channels (the uninstall took both away again); 11 of
11 with the later atapi.sys that BlackWingCat's package carries (5.0.2195.6941); and 11 of 11 in upgrade acceptance #122,
where every other test's result is that of #121.
A user's machine can tell how long its driver looked for drives: `test/logonrecorder.c` (LOGONREC.EXE) writes the
driver's own measurement (FirstBusScanTimeInMs below HARDWARE\DEVICEMAP\Scsi) into its report.

## B. Needs a USER-MODE low-level foundation (dispatcher/loader hook or a subsystem)

Buildable without a kernel driver, but each needs a non-trivial piece of
machinery built first (an exception-dispatcher hook, a manifest/assembly engine,
a tracing runtime, …), so they come after the easy functions.

### B1. Vectored Exception Handling — DONE (implemented and validated W2K == XP)
`ntdll`: RtlAddVectoredExceptionHandler, RtlRemoveVectoredExceptionHandler;
`kernel32`: AddVectoredExceptionHandler, RemoveVectoredExceptionHandler (forwarded).
Implemented in ExNtdll by hooking the ntdll exception dispatcher. The earlier
blocker — that W2K's RtlDispatchException is not exported, so a replacement
cannot call the real SEH dispatcher — was resolved with the RE tooling: W2K's
KiUserExceptionDispatcher IS exported, its one and only job is to call
RtlDispatchException, so its address is recovered at hook time by decoding the
first E8 CALL inside it. The hook (installed lazily on the first handler
registration, so a process that never uses VEH is never patched) overwrites the
dispatcher entry with a 5-byte JMP to a replacement that: runs the vectored
handler list; on EXCEPTION_CONTINUE_EXECUTION calls NtContinue to resume; and
otherwise reproduces the stock path by calling the recovered RtlDispatchException
then NtContinue/NtRaiseException. Validated on real W2K (strict P5): a registered
handler fires before SEH and resumes the thread, identically to native XP.

### B2. Activation Contexts / Side-by-Side assemblies -- API RUNTIME DONE (validated W2K == XP); LOADER INTEGRATION DONE
(2026-12-24: a Known DLL an activation context redirects -- comctl32.dll for Common Controls 6.0 -- now comes
from the assembly too, A30; the assembly's own user-control window classes serve its process, B38.)
`kernel32` CreateActCtxA/W, ActivateActCtx, DeactivateActCtx, AddRefActCtx,
ReleaseActCtx, ZombifyActCtx, QueryActCtxW, FindActCtxSectionStringA/W,
GetCurrentActCtx -- all implemented in `modules/exkernel/exsxs.c` and
comparatively validated against native XP (create from a manifest, activate,
GetCurrentActCtx, QueryActCtx basic information, FindActCtxSectionString hit and
miss, deactivate, revert). It is a genuine subsystem, not stubs:

  * a real forward-only manifest XML parser (prolog, comments, ' and " quoting,
    self-closing and paired tags) that extracts the assembly identity, the
    `<file>` DLL-redirection entries, `<windowClass>` entries and `<comClass>`
    CLSID entries into real section tables;
  * a real reference-counted context object, created from a manifest file or a
    module's RT_MANIFEST resource, UTF-8 (with BOM) widened through CP_UTF8;
  * a real per-thread activation stack kept in a lazily-allocated TLS slot (so it
    does not rely on the Windows 2000 TEB layout, which has no activation-stack
    field), with Windows-shaped thread-tagged cookies and LIFO deactivation;
  * real section lookups honouring FIND_ACTCTX_SECTION_KEY_RETURN_HACTCTX exactly
    as the system does (hActCtx returned, reference-counted, only when asked).

**The image loader honours activation contexts too (2026-12-08)** -- see "Side-by-Side
in the Windows 2000 image loader" below: the WinSxS store and publisher policy
(`exsxs_store.c`), the PE/manifest reader (`exsxs_image.c`), the process default
context, and the loader integration (`exsxs_loader.c`) that makes CreateProcess and
LoadLibrary resolve an XP program's side-by-side DLLs (Office 2010's Visual C++ 2008
runtime) exactly where XP's loader finds them. `FindActCtxSectionGuid` (CLSID lookup
by GUID) and the ntdll `Rtl*ActivationContext*` family are shipped (see the SxS section
below). Still deferred: registration-free COM through `CoCreateInstance` (Windows
2000's ole32 never consults an activation context; callers that query
`FindActCtxSectionGuid` themselves get the answer), and the byte-exact
ACTIVATION_CONTEXT_DATA section blob that `lpData` points at for callers that parse it
raw (ExWrapper models the manifest as a parsed entry list instead).

### B3. Raw Input (HID) -- DONE (ExUser, ExNtos.sys; validated W2K == XP SP3)
`user32`: GetRawInputData, GetRawInputBuffer, GetRawInputDeviceList,
GetRawInputDeviceInfoA/W, GetRegisteredRawInputDevices, RegisterRawInputDevices,
DefRawInputProc, and Windows XP's queue status QS_RAWINPUT.
How it works, what it was compared with and what is left: "Steam on Windows 2000, step 2"
below. In short: the registrations, the delivery rules and WM_INPUT are ExUser's
(`modules/exuser/exuser_raw*.c`); a mouse's records come from the mouse class driver itself,
copied by ExNtos.sys (`modules/exntos/exntos_pointer.c`); the keyboard's from Windows 2000's
low-level hook, which has every field; other HID devices are read directly.
Who needs it (the import audit, "What XP-era programs import"): games and SDL2 (Steam's
client), Windows XP's DirectInput 8, and Media Player Classic - Home Cinema 1.7.13, which
imports it statically for its remote-control and multimedia-key support.

### B4. Credential Manager -- CORE CLUSTER DONE (implemented; validated W2K == XP)
`advapi32`: the core read/write/enumerate/delete/free cluster is implemented in
`modules/exadvapi/exadvapi_cred.c`: **CredWriteW/A, CredReadW/A,
CredEnumerateW/A, CredDeleteW/A, CredFree**.

The foundation this needed -- an encrypted per-user credential store -- is built
on primitives Windows 2000 already ships, so nothing is stubbed. XP's own
transport is RPC to lsass (which owns the vault); that transport is not the
application contract. The contract is "a credential written can be read,
enumerated and deleted, and its secret is not kept in clear text," and this
module honours it:
  * Storage: HKCU\Software\ExWrapper\CredentialStore\<type>\<target>, one
    REG_BINARY value per credential, keyed by (TargetName, Type) exactly as the
    vault keys it; the registry's case-insensitive value-name matching gives the
    vault's case-insensitive target matching for free.
  * Encryption at rest: Windows 2000's own DPAPI (crypt32!CryptProtectData,
    resolved on demand), sealed under the current user -- the secret is
    genuinely protected, as on XP.

Signatures, the single-allocation return model, CredFree==LocalFree, and the
error codes (ERROR_INVALID_PARAMETER for a NULL credential, ERROR_NOT_FOUND for
a miss) were reverse-engineered from XP's advapi32 with Ghidra/REA. Comparatively
validated by comptest's `cred-manager` check: write a GENERIC credential, read
it back and compare every caller-set field, enumerate it by a target prefix,
delete it, and confirm the follow-up read returns FALSE with ERROR_NOT_FOUND --
identical on W2K (shim) and XP (native). One W2K-specific detail the comparison
exposed: Windows 2000's early DPAPI rejects a NULL `szDataDescr` from
CryptProtectData with ERROR_INVALID_PARAMETER (it became optional in XP), so the
shim always supplies a description.

Since done: the marshalling helpers (CredMarshalCredential/CredUnmarshalCredential/
CredIsMarshaledCredential), CredRename, and the Credp* internal helpers Windows XP's credui.dll
imports (CredpConvertCredential, CredpConvertTargetInfo, CredpEncode/DecodeCredential: see
"Outlook's and SharePoint Workspace's password prompt" below). Still to do (a follow-on, NOT
stubbed): Cred*DomainCredentials, CredGetTargetInfo and CredGetSessionTypes -- the four credui.dll
needs for its own saving and pre-filling of credentials.

### B5. Event Tracing for Windows (ETW) and WMI event consumer
`advapi32`: TraceMessage, TraceMessageVa, the Wmi*Trace*/Wmi*Event* family.
Foundation: an ETW provider/consumer runtime.

**Session-control cluster DONE (implemented; validated W2K == XP).** The four
controller shorthands -- **QueryTraceW/A, StopTraceW/A, UpdateTraceW/A,
FlushTraceW/A** -- are implemented in `modules/exadvapi/exadvapi_etw.c`. They do
not need a new ETW runtime: Windows 2000's advapi32 already exports the full
controller `ControlTraceW/A`, and XP's four entry points are one-line forwarders
to it with a fixed EVENT_TRACE_CONTROL_* code. Reverse-engineering XP's
advapi32 (REA/Ghidra) confirmed the exact mapping -- QUERY=0, STOP=1, UPDATE=2,
FLUSH=3 -- and this module reproduces it, so the real work (session lookup,
buffer management, the final flush on stop) is done by the Windows 2000 kernel's
own tracing implementation. Comparatively validated: against a non-existent
session both the shim (W2K) and native XP return ERROR_WMI_INSTANCE_NOT_FOUND
(0x1069) from QUERY and a genuine non-zero failure from the others. Still
deferred here: the provider/consumer runtime pieces (TraceMessage, the Wmi*
event family), which do require a new runtime.

### B6. Software Restriction Policies (SAFER) — LEVEL OBJECTS AND THE TOKEN COMPUTATION DONE (validated W2K == XP); policy engine still deferred
`advapi32`: SaferCreateLevel, SaferCloseLevel, SaferComputeTokenFromLevel,
SaferGetLevelInformation, SaferGetPolicyInformation, SaferIdentifyLevel,
SaferSetLevelInformation/SaferSetPolicyInformation, SaferRecordEventLogEntry and
the Saferi* internals; plus the Authz level family (CreateCodeAuthzLevel, …).

**Shipped** (`exadvapi_safer.c`): the level-object lifetime and its
programmatic, locale-independent attributes —
`SaferCreateLevel` / `SaferCloseLevel` / `SaferGetLevelInformation`, each also
exported under its engine-internal twin name
(`CreateCodeAuthzLevel` / `CloseCodeAuthzLevel` / `GetInformationCodeAuthzLevelW`),
six exports from three implementations. Levels live in a small lock-free table;
`SaferGetLevelInformation` serves `SaferObjectLevelId` and `SaferObjectScopeId`.
The comparative harness shows W2K-shim == XP-native for create → query level id →
query scope id → too-small-buffer rejection → close → stale-handle rejection →
twin-name create/close. XP reaches the same results because its engine
self-initializes from the always-present default policy on first call; the shim
needs no engine for these operations because it reads back only what the caller
supplied at create time.

**Shipped since (2026-12-22, B29):** `SaferComputeTokenFromLevel` and its engine
name `ComputeAccessTokenFromCodeAuthzLevel` -- Windows XP's code
(`exadvapi_safertoken.c`): the token each of Windows XP's five levels gives, which
XP's engine fixes for every level object it loads (SaferpEnforceDefaultLevelDefinitions)
whatever the policy says, so no rule engine is needed for it. Windows Installer 4.5
starts every EXE custom action with its token.

**Still deferred** (needs the policy evaluation engine over hashes / paths /
certificates): the policy-dependent `SaferGetLevelInformation` info classes
(friendly name, description, built-in definition — localized, so fabricating
them would also break the "all W2K languages" requirement; the shim returns
ERROR_INVALID_PARAMETER for them rather than inventing data),
`SaferIdentifyLevel`, `SaferGetPolicyInformation` /
`SaferSetPolicyInformation`, `SaferSetLevelInformation`, and the `Saferi*`
internals (`SaferiIsExecutableFileType` → `FUN_77df98ec`, a policy-list lookup).

### B7. COM NDR proxy/stub runtime
`ole32`: the ComPs_* proxy/stub forwarders. `rpcrt4`: the Ndr* and Ndrp* type
marshalling additions, I_Rpc* internals, RpcError* records.
Foundation: the matching NDR runtime version.

### B8. DirectDraw / GDI device interface — DdEntry1..56 DONE (2026-12-14)
`gdi32`: DdEntry0 … DdEntry56 (Windows XP SP3's 57 DirectDraw / Direct3D kernel
entry points), GdiDrawStream.

**Shipped:** DdEntry1..56, the ones Windows XP's d3d8thk.dll imports (and with it
Direct3D 9 and 8): ExGdi, through the augmented gdi32.dll, enters Windows 2000
gdi32's own system call of the same kernel service -- Windows 2000's win32k has
every one of them. See "Direct3D 9 on Windows 2000" below. **Not provided:**
DdEntry0 (NtGdiDxgGenericThunk, a Windows XP kernel service Windows 2000 does not
have; no one imports it) and GdiDrawStream (what XP's visual-style engine draws
with: ExUxTheme never loads a visual style).

### B9. LSA policy extensions
`advapi32`: LsaLookupNames2, LsaQueryForestTrustInformation,
LsaSetForestTrustInformation, LsaIC* — depend on newer LSA RPC interfaces.

### B10. C runtime formatted-I/O engine — PRINTF AND SCANF SIDES DONE
The **printf** engine is now built and lives in `core/exformat.c`
(ExCoreFormatA / ExCoreFormatW): all integer/string/char/pointer conversions
with the full flag/width/precision/length grammar, wide and narrow, plus an
x87 floating-point path for %f/%e/%g. On top of it ship, validated against
native: `ntdll` _vsnwprintf, and `msvcrt` _vscprintf / _vscwprintf / _scprintf /
_scwprintf (count-only printf).
- Validation note (integer/string/hex): _vsnwprintf is confirmed W2K-shim ==
  XP-native via the comparative harness.
- Floating point is implemented but NOT comparatively validated here: native
  `ntdll` _vsnwprintf has no %f support at all (so it is the wrong oracle), and
  calling native `msvcrt` _vscprintf from the freestanding, no-CRT test harness
  is unreliable (it needs CRT/locale init the harness lacks). The float path is
  therefore a documented best-effort superset, exercised only where callers need
  a length for buffer sizing.
The **scanf** engine is now built too, in `modules/exmsvcrt/exmsvcrt.c`
(ExMsvcrtScanCore), backing `msvcrt` _snscanf / _snwscanf (validated W2K-shim ==
XP-native): one width-parameterised engine for narrow and wide input covering
d i u o x X (integer), c, s, [...] scanset (with ^negation and a-z ranges),
e f g E G (floating point), p, n and %%, with the `*` suppression flag, field
widths and h / l / ll / L / I64 length modifiers; locale-independent digit, sign
and whitespace classification. The comparative test exercises integers, hex, a
string, a character, an exactly-representable float, a scanset, a wide string
and the partial-match field count -- all identical to native XP.
**B10 is now COMPLETE.** The console layer the remaining members needed was
built in `modules/exmsvcrt/exmsvcrt_conio.c`, so the whole wide console-I/O
cluster ships and is validated W2K == XP: `_putwch` / `_cputws` / `_cwprintf`
(the console sink on top of ExCoreFormatW) and `_getwch` / `_getwche` /
`_ungetwch` / `_cgetws` / `_cwscanf` (on top of the shared ExMsvcrtScanCore).
The mechanism was reverse-engineered from XP msvcrt (WriteConsoleW with a
redirected-handle byte fallback; the `_cgets` buffer convention buf[0]=max /
buf[1]=count / text at buf[2]; the one-char `_ungetwch` pushback). The
comparative `wide-conio` check feeds the console with WriteConsoleInputW (so the
readers never block headless) and verifies every return value identically on
W2K (shim) and XP (native).

### B11. C++ exception-handling runtime
**RESOLVED (2026-12-23): Windows Vista's C++ and structured exception handlers,
and Windows XP's C++ helpers, are ExMsvcrt's, exported by the augmented msvcrt.dll**
(`modules/exmsvcrt/exmsvcrt_cxxeh.c` / `.S`, `exmsvcrt_eh4.c` / `.S`,
`exmsvcrt_ehstate.c`).

The old worry here -- that these functions act on the state of "the specific msvcrt
instance the program is linked against", so a separate module would act on the wrong
copy -- does not hold, for the same reason as the locale cluster below: a program
built for msvcrt.dll has one C runtime, Windows 2000's msvcrt.dll, and ExMsvcrt works
on that runtime's own state. What the handlers share with it:
* the exception a catch block handles and its context ("throw;"): Windows 2000's own
  per-thread fields (_tiddata +0x74 / +0x78), so a "throw;" is found whichever
  runtime's handler -- this one for Visual C++ 2005 frames, Windows 2000's
  __CxxFrameHandler for Visual C++ 6 frames -- ran the catch block. The layout is
  recognized once per process, not assumed: the thread's identifier at +0x00, and the
  handlers set_terminate, set_unexpected and _set_se_translator install found at
  +0x68 / +0x6C / +0x70 (an msvcrt with another layout gets fallback fields: everything
  works, "throw;" is not shared with the runtime's own handler);
* the translator (_set_se_translator), read through the runtime's own setter;
* terminate() / unexpected() and the thrown objects' throw: the runtime's own
  (?terminate@@YAXXZ, ?unexpected@@YAXXZ, _CxxThrowException), whose records are
  Vista's too.
The fields Vista's runtime added -- how many unwinds are in progress
(uncaught_exception), the specification of an unexpected() call, the rethrow flag and
the chain of catch blocks in progress -- exist in no Windows 2000 runtime, so ExMsvcrt
keeps them per thread (a TLS slot taken on first use, freed at thread exit).

What is provided, each Vista SP2's code (msvcrt.dll 7.0.6002, read with Microsoft's
symbols; Visual C++ 2005's frame.cpp, trnsctrl.cpp and chandler4.c):
* **__CxxFrameHandler3 / __CxxFrameHandler2** -- every FuncInfo generation
  (0x19930520..0x19930522, the /EHs flag), catch by value / reference / pointer with
  the base-class adjustments and virtual bases (the copy constructor's flag),
  "throw;", the catch-depth rules for exceptions inside catch blocks, the
  structured-exception translator (its guard registration, the recursive search,
  control back in the translator's caller), catch(...) of /EHa code for structured
  exceptions, exception specifications (unexpected() inside Vista's own try/catch(...)
  with Vista's FuncInfo, std::bad_exception with Vista's type data), the forward
  compatibility handler of newer throws, and the guard registrations carrying a
  cookie XORed with their address (an overwritten one ends the process as a /GS
  failure does);
* **_except_handler4_common, _local_unwind4, _seh_longjmp_unwind4** -- the EH4 frame:
  the scope table decoded with the program's cookie, the frame's GS and EH cookies
  checked by the program's own __security_check_cookie before and after filters and
  __finally blocks run, a C++ object taken by __except destroyed;
* Windows XP's C++ helpers Windows 2000 lacks: __DestructExceptionObject,
  __uncaught_exception, the managed catch helpers (__CxxExceptionFilter,
  __CxxRegister/UnregisterExceptionObject, __CxxDetectRethrow,
  __CxxQueryExceptionSize, __CxxCallUnwindDtor, and Vista's __CxxCallUnwindDelDtor /
  __CxxCallUnwindVecDtor), and the constructors bad_cast(const char *),
  bad_cast(const char * const *), bad_cast() and bad_typeid() closures, and Vista's
  exception(const char * const &, int) -- on Windows 2000's own classes.
The handler's own guarded blocks are compiled against Windows 2000 msvcrt's
_except_handler3; the routines that set another function's EBP and ESP or relink
fs:[0] are Vista's instruction for instruction in assembly.

Why: InkBall (Vista) and the Direct3D shader compiler d3dcompiler_47.dll import
__CxxFrameHandler3 and _except_handler4_common from msvcrt.dll, so they did not load.
Verified: VISTAEHT (`test/vistaehtest.c` with its C++ parts and assembly frames) 33 of
33 on Windows 2000 (upgrade acceptance #106, the functions reached through the augmented
msvcrt.dll as a program built for Vista reaches them; every other suite passed and the
uninstall check after it found the machine as Windows had it) -- 15 C++ checks of /EHs code (catch by value / reference / base /
adjusted pointer / virtual base, const, rethrow, throw inside a catch block,
unwinding order, uncaught_exception, a bad_cast thrown by Windows 2000's own
__RTDynamicCast caught as bad_cast and exception, a structured exception passing a
/EHs catch(...)), the two exception-specification cases (std::bad_exception and an
allowed int), three of /EHa code (catch(...) of a structured exception, the
translator caught in the frame and in the frame outside, nothing leaked), nine EH4
frames laid out as Visual C++ 2005 lays them out (filters taking, passing and
continuing, __finally in local and global unwinds, GetExceptionInformation, a C++
object destroyed by __except, a /GS cookie, and an overwritten EH cookie ending the
process with STATUS_STACK_BUFFER_OVERRUN), and the 41 names msvcrt.dll publishes.
(clang's own EH4 output cannot serve as the test's frames: it measures its EH cookie
from the frame's real EBP, the handler -- Vista's as much as this one -- from the
registration, which clang places lower when it saves registers first.)
The bounds-checked functions and _ftol2 family of the same programs: E6 below.
d3dcompiler_47.dll itself loads and compiles shaders on Windows 2000 (the WebGL / Direct3D
paragraph of the Mypal section); InkBall needs, besides these functions, Vista's game
licensing, which is not provided.

**RESOLVED (was B11): the CRT locale/state cluster is now implemented** in
`modules/exmsvcrt/exmsvcrt_locale.c`: the seven accessors (`__iob_func`,
`__pctype_func`, `___mb_cur_max_func`, `___lc_codepage_func`, `___lc_handle_func`,
`___setlc_active_func`, `___unguarded_readlc_active_add_func`),
`__crtCompareStringW` / `__crtGetStringTypeW` / `__crtLCMapStringW`, and
`_wcserror` / `__wcserror` / `_wtof`. The earlier worry — that a separate module
could only expose its *own* CRT copy — does not apply: Windows 2000's msvcrt.dll
still ships the underlying DATA exports (`_pctype`, `_iob`, `__mb_cur_max`,
`__lc_codepage`, `__lc_handle`, `__setlc_active`, `__unguarded_readlc_active`) and
the narrow `strerror`/`wcstod`; so the shim resolves them in the running
process's own msvcrt via GetProcAddress and returns pointers into — or values
from — that real instance, which is exactly the state the program already shares.
Return-by-value vs return-by-address for each accessor was confirmed by
disassembling XP's msvcrt. Validated identically on W2K (shim) and XP (native)
by comptest's `crt-locale-cluster` check.

### B12. setupapi device-installation / INF / catalog subsystem
`setupapi`: the CM_* (Config Manager), SetupDi* additions, SetupEnumInfSections*,
Setup*FileQueue*, pSetupInstallCatalog, pSetupVerifyFile/pSetupVerifyCatalogFile,
pSetupInfCacheBuild, pSetupGetVersionInfoFromImage, and the privilege helpers
pSetupDoesUserHavePrivilege / pSetupEnablePrivilege / pSetupIsUserAdmin.
Foundation: the device-installation, INF-parsing and driver-catalog machinery.
(2026-12-22: the string table, the memory/path/code-page utilities, the privilege
helpers, pSetupStringTableEnum and pSetupAppendStringToMultiSz are Windows 2000's
own functions under Windows XP's names; pSetupInstallCatalog, pSetupVerifyCatalogFile
and pSetupIsUserAdmin are ExSetup's Windows XP code -- see "setupapi's Windows XP
names" in the .NET section below, which lists what stays open.)

### B13. CryptoAPI provider type PROV_RSA_AES (24) -- SYSTEM-WIDE, EPHEMERAL HALF DONE (2026-12-08); containers deferred
Windows XP SP3 / Server 2003 added the **"Microsoft Enhanced RSA and AES Cryptographic Provider"**,
the only CryptoAPI provider with SHA-256/384/512, AES and RSA-OAEP. Windows 2000 has no provider
of type 24, so `CryptAcquireContext(..., PROV_RSA_AES, CRYPT_VERIFYCONTEXT)` fails with
`NTE_PROV_TYPE_NOT_DEF`. This was the **confirmed root cause of Office 2010 error 25004** (the
Software Protection service, see the SPP section below) **and of "Microsoft Office ... cannot verify
the license for this product" in every Office 2010 application** (MSO.DLL's licensing client, see
"Office 2010 applications: the license cannot be verified" below).

**Implemented** (`modules/exadvapi/exadvapi_aesprov.c` + `exadvapi_cryptoapi.c`, on the shared
static crypto library `core/crypto` / `include/excrypto.h`): the ephemeral (verification-context)
provider with XP SP3 semantics -- MD5/SHA-1/SHA-256/384/512 hashes (`HP_ALGID/HASHVAL/HASHSIZE`,
settable `HP_HASHVAL`, `CryptDuplicateHash`, `CryptHashSessionKey` in both byte orders);
**`CALG_HMAC`** keyed with a session key over any of those hashes (`HP_HMAC_INFO` with the caller's
or the RFC 2104 default pad strings, the key XORed into them as rsaenh does -- for 64-byte-block
hashes exactly RFC 2104's HMAC); AES-128/
192/256 session keys (`CryptGenKey`, `CryptDeriveKey` from an MD5/SHA-1/SHA-2 hash with MSDN's
derivation rule -- the 0x36/0x5C stretch that [MS-OFFCRYPTO] document encryption relies on --
`PLAINTEXTKEYBLOB` and `SIMPLEBLOB` import/export, CBC/ECB, PKCS#5, `KP_IV/MODE/PADDING/...`,
multi-call and size-query `CryptEncrypt`/`CryptDecrypt`); RSA `PUBLICKEYBLOB`/`PRIVATEKEYBLOB`
import/export (an imported private key becomes the context's `AT_KEYEXCHANGE`/`AT_SIGNATURE`
key, as in rsaenh), PKCS#1 v1.5 `CryptSignHash`/`CryptVerifySignature` (with/without the hash
OID), RSA encryption and session-key wrapping with PKCS#1 v1.5 or OAEP (`CRYPT_OAEP`);
`CryptGetProvParam` (`PP_NAME`, `PP_ENUMALGS(_EX)`, ...), `CryptSetProvParam` (a verification
context has no settable parameter: `NTE_BAD_TYPE`), `CryptContextAddRef`, `CryptGetUserKey`.
RSA private operations use the CRT and are re-checked with the public exponent before release.

**Routing contract:** the native Windows 2000 CryptoAPI is always asked first; the provider only
serves type-24 `CRYPT_VERIFYCONTEXT` requests that Windows 2000 answers with "type/provider not
defined"; every native handle goes to the native function untouched (a registry of our own
handles decides, without dereferencing foreign values), and our handles never reach a native
provider (a call mixing the two -- a native hash with our key, ... -- is refused with the standard
error).

**Wiring: system-wide, like XP (since 2026-12-08).** The augmented advapi32 forwards its 29
CryptoAPI exports that take or return a provider/key/hash handle to ExAdvapi's dispatcher of the
same name (`tools/augment_sysrepl_office.py`, REDIRECTS), and keeps each original routine at an
**ordinal-only alias, ordinals 1100..1128** (the order of `CRYPTOAPI_REDIRECTS`, mirrored by
`EX_NATIVE_CRYPTO_ROUTINE` in `exadvapi_crypto.h`). ExAdvapi no longer imports a single CryptoAPI
name from advapi32 (the import would resolve to itself); it reaches the genuine routines through
those aliases only, and detects the one unsafe mix -- an advapi32 that forwards the names but has
no aliases -- by the name resolving to its own entry point, answering `NTE_PROVIDER_DLL_FAIL`
instead of recursing. Ordinal-only aliases add no name, so advapi32's export name table and every
import hint compiled into the system's binaries are unchanged (588 names, same order, verified).
Why system-wide rather than per program (the first wiring, 2026-12-07, rewrote osppsvc.exe's own
import slots in memory): every Office 2010 application needs the provider too, through **MSO.DLL**,
a DLL loaded into each application, and MSO's handles then flow into crypt32, which calls
advapi32 itself -- an image-scoped redirection reaches neither. XP has the provider for every
program; so does Windows 2000 with ExWrapper now. Cost and blast radius: in a process that never
creates a type-24 context, the dispatcher adds one interlocked read per CryptoAPI call before the
genuine routine; native handles are never interpreted; the provider's state is created on first
use and never torn down at process detach (other DLLs may still release handles from their own
detach). A GOTCHA found on the way: `extend()` used to overwrite an EAT slot silently when a pinned
ordinal was already taken (aliases first placed at 1010 landed on the Cred* forwarders appended at
1006..1018, turning `CredDeleteW` into `CryptAcquireContextA`); it now refuses a taken ordinal and
plans pinned slots before appended ones.

**Verification:** `test/host/excrypto_hosttest.py` (2563 checks vs Python `cryptography`),
`test/host/aesprov_hosttest.py` (359 checks: osppsvc's exact call sequences, **MSO.DLL's licensing
session key** -- AES-256 `CryptGenKey`, the service's 1024-bit RSA key, PKCS#1 v1.5 `SIMPLEBLOB`
export, unwrapped by `cryptography` --, `CALG_HMAC` over every hash with default and supplied pads
and a mid-stream `CryptDuplicateHash` against Python's `hmac`, `CryptDeriveKey` for every hash/AES pair against MSDN's
rule, `CryptHashSessionKey`, the genuine-routine resolution in three advapi32 configurations
(augmented / plain / forwarding-without-aliases), under ASan/UBSan, plus a 10-thread stress clean
under ThreadSanitizer), and the on-target known-answer test `test/aesprovtest.c` -- **20/20 on
Windows 2000** (upgrade run #9), including the system-wide checks: through the *system* advapi32,
MSO's own `CryptAcquireContextA(NULL, NULL, PROV_RSA_AES, CRYPT_VERIFYCONTEXT)`, SHA-256 and
`CryptDeriveKey` known answers, and crypt32's `CryptHashCertificate` with a PROV_RSA_AES handle
(crypt32 passing our handle on to advapi32).

**Diagnostics (test runs only, never shipped):** `EXWRAPPER_DIAGNOSTIC_DEFINES="-DEXADVAPI_CRYPTO_TRACE"
./build.sh` builds an ExAdvapi that writes the provider's events and *every* refused CryptoAPI
request — the provider's own and the native CryptoAPI's, each with the entry point that raised it —
to COM1 as `EXAES[pid] ...`. COM1 is opened per line and never held (serial ports admit one open
handle; a held port silences every other writer). GOTCHA: any other in-process COM1 holder — e.g.
the `-DEXRPC_GPA_TRACE` ExRpcrt4 — silences these lines, so never combine the two traces. Since the
provider is system-wide, a trace build logs from every process that uses CryptoAPI.

**Deferred (each fails cleanly with the standard CryptoAPI error today):**
- *Persistent key containers* (named containers, `CRYPT_NEWKEYSET`, `CRYPT_DELETEKEYSET`, machine
  keysets) -- needs the DPAPI-protected per-user/machine key-file store
  (`%APPDATA%\Microsoft\Crypto\RSA\<SID>`, `%ALLUSERSPROFILE%\...\MachineKeys`). Such requests get
  the native `NTE_PROV_TYPE_NOT_DEF` unchanged.
- *Listing the provider* in `CryptEnumProviders` / `CryptEnumProviderTypes` /
  `CryptGetDefaultProvider`: deliberately not done while containers are missing -- a program that
  picks a provider from that list to create a persistent key (certificate enrollment) would pick
  one that cannot hold keys. Acquisition by type, or by either of the provider's names (XP SP3's
  and XP SP2's "... (Prototype)"), works.
- *RSA key-pair generation* (`CryptGenKey(AT_KEYEXCHANGE/AT_SIGNATURE)`): needs prime generation
  (Miller-Rabin over the bignum layer) -- `NTE_BAD_ALGID` today.
- *The block-cipher MAC* (`CALG_MAC`) and the legacy RC2/RC4/DES/3DES ciphers under type 24 (the
  native `PROV_RSA_FULL` providers already offer those); with them, the `CRYPT_IPSEC_HMAC_KEY`
  form of an HMAC key (an RC2 `PLAINTEXTKEYBLOB` of any length).

### B14. AttachConsole: joining another process's console -- DONE (ExConsrv in csrss + ExKernel, validated W2K == XP, 2026-12-16)
Windows XP added AttachConsole(dwProcessId): a process without a console joins the console of
another process, most often its parent's (ATTACH_PARENT_PROCESS), so that a GUI program started
from a command prompt can write there (Chromium's `--enable-logging`, command-line tools built as
GUI programs). Read with symbols (kernel32, winsrv, csrsrv 5.1.2600.5512): XP's kernel32 sends the
console server request 0x20252 (ConsolepAttach) with { dwProcessId, CONSOLE_INFO, CtrlRoutine,
PropRoutine } and then sets the process up exactly as AllocConsole does after its own request
(SetUpHandles, the Ctrl handler list, the input wait handle, the thread's console language);
XP's SrvAttachConsole refuses a caller already in a console (STATUS_ACCESS_DENIED), takes
ATTACH_PARENT_PROCESS as the creator, locks the target (CsrLockProcessByClientId:
STATUS_UNSUCCESSFUL -> ERROR_GEN_FAILURE when there is no such process), opens it as the caller for
PROCESS_ALL_ACCESS, then does what csrsrv does when a process is created inside a console --
CSR_PROCESS_CONSOLEAPP, the target's console data (0x58 bytes) copied over the caller's, the console
server's AddProcessRoutine -- answers STATUS_INVALID_HANDLE when the target has no console, maps the
console's events into the caller, records its Ctrl and properties routines and gives the console's
first three handles (3, 7, 11) as the standard handles.
Windows 2000's console server (winsrv 5.0.2195.7029) has every one of those building blocks -- the
same CSR process record, the same 0x58 bytes of console data, the same AddProcessRoutine and
ConnectRoutine, the same CONSOLE_INFO and 0x638-byte connection information -- but no request that
runs them for a running process (its requests end at 0x251).
How it is done (include/exconsole.h):
* **ExConsrv.dll**, inside csrss. The augmented winsrv forwards ConServerDllInitialization to a
  routine of the augmented ntdll (ExConServerDllInitialization, tools/sysdll_routines.py) that loads
  ExConsrv.dll and calls its initialisation -- or winsrv's own, kept at ordinal 1100, when ExConsrv
  cannot be loaded, so csrss starts whatever happens to the file. ExConsrv runs winsrv's
  initialisation, then, only for a console server that is exactly Windows 2000's (requests
  0x200..0x251, 0x58 bytes of data, the routines present), adds request 0x252 -- XP's
  ConsolepAttach number -- by which a thread names the process whose console it will join, puts a
  handler in front of SrvAllocConsole (request 0x224) and wraps the DisconnectRoutine so a process
  that ends takes its names with it. A thread's AllocConsole request after it named a target is the
  attach, step for step as XP's SrvAttachConsole, made of the console server's own public routines:
  CsrLockProcessByClientId, the access check as the caller, CSR_PROCESS_CONSOLEAPP, the console data
  copied, AddProcessRoutine (inherits the console and its handles, adds the process to the console),
  then ConnectRoutine for the inherited console (maps the input wait event and initialisation events
  into the caller, records the Ctrl and properties routines -- the two steps XP does inline), and
  the answer in AllocConsole's CONSOLE_INFO with XP's standard handles. A failure leaves the caller as
  it was (the console server's routines take it out of the console; its flags and console data are
  put back).
* **ExKernel's AttachConsole** names the target (request 0x252), then calls Windows 2000's own
  AllocConsole -- whose client side is XP's AttachConsole's, and whose console state (the Ctrl
  handler list, the input wait handle) only kernel32 can set -- and takes the name back afterwards.
  Names are kept per thread, so threads attaching and allocating at once cannot take each other's.
  Before the first boot with ExConsrv the console server answers request 0x252 with
  STATUS_ILLEGAL_FUNCTION and AttachConsole fails (ERROR_INVALID_FUNCTION) without creating a
  console.
Validated by `test/attachconsoletest.c` (ATTACHC.EXE, in the acceptance run's batch console): a copy
started with DETACHED_PROCESS attaches to the parent's console (same console window, handles 3 / 7 /
11, its text in the parent's screen buffer), a second attach gives ERROR_ACCESS_DENIED, a missing
process ERROR_GEN_FAILURE, its own id ERROR_INVALID_HANDLE, a Ctrl+Break of its own process group
reaches its SetConsoleCtrlHandler handler, FreeConsole and attaching again work -- 16 of 16 with the
same values on Windows XP SP3 and on Windows 2000.
Two differences stay, both about what the attached process has, not what it is told: the console
server's ConnectRoutine gives it a command history of its own (as a process started in the console
has; XP's attach gives none) and tells USER it is a console process (ConsoleNotifyConsoleApplication)
and which window station the console uses -- XP's SrvAttachConsole skips those three steps. And XP
leaves the copied console data and the console-application flag behind when an attach fails (a
target without a console), which makes its next AttachConsole fail with ERROR_ACCESS_DENIED; here a
failed attach leaves the process as it was.

**Standard handles that work -- where ExWrapper goes beyond Windows XP (2026-12-25).** XP's answer names
handles 3, 7 and 11 whatever the target's slots hold. cmd.exe leaves its slot 7 closed after a command run
with `> file 2>&1` (B37), so a process attached then is told that its standard output is a handle it does not
have -- and on Windows XP SP3 the Adobe CS4 installers, which reopen stdout on it unchecked, end with
0xC000000D. ExKernel's AttachConsole therefore has a fifth step (`exkernel_console.c`, "STANDARD HANDLES THAT
WORK"): each standard handle Windows 2000's AllocConsole installed from XP's answer that the console server
does not take as a console handle of its kind -- ERROR_INVALID_HANDLE from GetNumberOfConsoleInputEvents for
standard input, from GetConsoleScreenBufferInfo for standard output and error -- is replaced with a new
inheritable handle to the console's input buffer (CONIN$) or active screen buffer (CONOUT$), opened as any
console program opens them; the console server gives it the first free slot, which in cmd.exe's case is the
slot XP named, 7. A handle XP's answer serves stays exactly as XP gives it, any other refusal (a write-only
screen buffer handle: ERROR_ACCESS_DENIED) leaves it alone, and a process started with STARTF_USESTDHANDLES
keeps its creator's handles (AllocConsole installs none there). ATTACHC's freed-slot phase checks it: the
parent moves its standard output and error off slot 7 and closes 7, then a copy of itself attaches and writes
to its standard output. Windows 2000 + ExWrapper: the child's handles 3I 7O 11O 15O (7 the new screen buffer
handle), the write succeeds and the text is in the parent's console ("freed-slot-standard-output (ExWrapper:
the console's screen buffer)", "freed-slot-mark (ExWrapper: in the parent's console)", 7 of 7, lab sessions
41a and 41c); Windows XP SP3: the write fails with ERROR_INVALID_HANDLE ("(Windows XP: no handle 7)").

### B15. Session-change notifications: SERVICE_ACCEPT_SESSIONCHANGE and WM_WTSSESSION_CHANGE -- DONE (ExWinlogon + ExCore + ExAdvapi + ExUser, validated W2K == XP, 2026-12-16)
AnyDesk's service (9.8.5) reports SERVICE_RUNNING accepting 0xC5 -- STOP, SHUTDOWN, POWEREVENT and
Windows XP's SESSIONCHANGE (seen live in services.exe). Windows 2000's service controller
(5.0.2195.7035, RSetServiceStatus @ 0x01004227) refuses every accepted-controls bit above 0x7F with
ERROR_INVALID_DATA; XP's (@ 0x01005e90) above 0xFF -- every other check of the status is the same
(read side by side). The service stayed in SERVICE_START_PENDING ("Could not update the service
status") and AnyDesk's installer gave up waiting ("The service was not started (2)").
What XP does with the bit: for each logon and logoff of session 0 its winlogon calls
I_ScSendTSMessage(SERVICE_CONTROL_SESSIONCHANGE, event, { 8, session }) from the place it tells
its notification packages (WlWalkNotifyList -> WlNotifyServices); termsrv does the same for the
other events (lock, unlock, connect, disconnect -- and not for session 0's logon and logoff);
services.exe's RI_ScSendTSMessage sends the control to every Win32 service that accepts it and is
neither stopped nor stopping, and the service's HandlerEx gets it on its dispatcher thread, never
during another control. termsrv also posts WM_WTSSESSION_CHANGE to the windows registered with
WTSRegisterSessionNotification (XP's checks: not a window -> ERROR_INVALID_PARAMETER, a window of
another process -> ERROR_WINDOW_OF_OTHER_THREAD, bad flags -> ERROR_INVALID_PARAMETER).
How it is done on Windows 2000 (include/exsession.h): Windows 2000's winlogon tells its
notification packages about the same four events, so ExWinlogon.dll -- registered by the installer
under Winlogon\Notify\ExWrapper -- records each one with its session in
HKLM\SOFTWARE\ExWrapper\SessionChange (a sequence number and sixteen slots; ExCore's
ExCoreReportSessionChange, through ntdll's registry services so ExCore still imports kernel32
alone). ExCore's ExCoreWatchSessionChanges gives a module the events recorded after it asked, on
one watcher thread per process (registry change notification). The augmented advapi32 repoints
SetServiceStatus and RegisterServiceCtrlHandlerExW/A at ExAdvapi (originals at ordinals
1160..1162): the status goes to Windows 2000's controller without SESSIONCHANGE; a service that
accepts it gets a HandlerEx of ExAdvapi's in front of its own (registered again under its name),
which calls its HandlerEx under a lock that the delivery of the events takes too -- so its
HandlerEx is never entered twice at a time, as on XP -- and SERVICE_CONTROL_SESSIONCHANGE with
XP's event code and WTSSESSION_NOTIFICATION while it is neither stopped nor stopping. ExUser's
WTSRegisterSessionNotification has XP's checks and posts WM_WTSSESSION_CHANGE to the registered
windows (the earlier version registered nothing and said Windows 2000 had no such events: it has
logon, logoff, lock and unlock). A service that never accepts SESSIONCHANGE runs as before.
Validated by `test/svcsessiontest.c` (SVCSESS.EXE): a service of its own and a window, the
workstation locked and unlocked -- 12 of 12 on XP SP3 and on Windows 2000. One difference stays:
another process's QueryServiceStatus shows the accepted controls without SESSIONCHANGE (0x01 for
the test's service, 0x81 on XP), since Windows 2000's controller keeps the status it accepted.
AnyDesk now installs on Windows 2000: its service reports RUNNING, and at the next logon it
starts its control process in the user's session, as on XP.

### B16. An image without imports starts with kernel32 loaded -- DONE (ntdll routine, validated W2K == XP, 2026-12-16)
AnyDesk.exe is a packer stub with no import directory at all. Windows XP's loader
(LdrpInitializeProcess, ntdll 5.1.2600.5512 @ 0x7c921571) loads kernel32.dll for every image of
the Windows GUI or console subsystem whether it imports it or not (then looks up
BaseProcessInitPostImport and BaseQueryModuleData, a missing one tolerated); Windows 2000's loader
loads only what the import table names, so the process started at kernel32!BaseProcessStartThunk
with no kernel32 mapped and died there (an access violation at its first instruction). The
augmented ntdll reroutes LdrInitializeThunk -- the entry the kernel calls for every new thread --
to a routine inside ntdll (tools/sysdll_routines.py, LOADER_INITIALIZE_THUNK): Windows 2000's own
LdrInitializeThunk first, then, on the process's first thread and only for subsystem 2 or 3,
LdrLoadDll("kernel32.dll"); a failure is reported as XP reports it (STATUS_APP_INIT_FAILURE hard
error, then the process ends). Code inside ntdll, so nothing is loaded into any other process.
Validated by `test/noimporttest.c` (NOIMPORT.EXE, linked with no import library at all): 6 of 6 on
XP SP3 and on Windows 2000; before, the process died silently.

### B17. The machine's sessions through wtsapi32 on a machine without a terminal server -- DONE (ExWinlogon + ExCore + ExAdvapi, validated W2K == XP, 2026-12-17)
Windows XP always runs its terminal server (Fast User Switching and Remote Desktop share it), so
wtsapi32's WTSEnumerateSessions and WTSQuerySessionInformation describe the console session there.
Windows 2000 Professional has none: its winsta.dll (5.0.2195, read with its symbols) refuses every
WinStation call with ERROR_APP_WRONG_OS (1151) when SharedUserData's suite mask lacks
VER_SUITE_TERMINAL (WinStationEnumerateW: the local-server binding is "not a terminal server",
-3 -> 0x47F), and wtsapi32 passes it on. AnyDesk's service logged "Could not enumerate sessions
(1151)" at every session; any program that lists the sessions or asks who is logged on found
nothing (WTSSESS 3 of 16 before).

**Windows XP's answers** -- wtsapi32.dll 5.1.2600.5512 read with its symbols, the console's data
measured on XP SP3 with `test/wtssessiontest.c` (WTSSESS.EXE dumps every answer, 113 of them):
- WTSEnumerateSessionsW / A: Reserved other than 0 or Version other than 1 ->
  ERROR_INVALID_PARAMETER; a missing output -> ERROR_INVALID_USER_BUFFER (the outputs present
  zeroed); else one LocalAlloc block (LMEM_ZEROINIT): the WTS_SESSION_INFO array, then the names.
  The console: session 0, "Console", WTSActive with a user logged on, WTSConnected at the logon
  prompt. The W form leaves the last error 0, the A form untouched.
- WTSQuerySessionInformationW: no output pointer -> ERROR_INVALID_USER_BUFFER; WTSSessionId is the
  session asked for (the caller's for WTS_CURRENT_SESSION), never looked up; a class above
  WTSClientProtocolType -> FALSE, the last error untouched; a session that does not exist ->
  ERROR_CTX_WINSTATION_NOT_FOUND. The console: WTSInitialProgram and WTSApplicationName refused for
  a session NAMED 0 (XP's code tests the argument itself; the last error untouched) and "" for
  WTS_CURRENT_SESSION; working directory, OEM id, client name and directory ""; user and domain as
  winlogon named them ("" at the logon prompt); "Console"; the state as a DWORD; client build and
  hardware id DWORD 0; product id and protocol type USHORT 0 (WTS_PROTOCOL_TYPE_CONSOLE); the
  client address family 0 (XP leaves Address[1..19] unwritten -- its stack's bytes; zero here); the
  client display 640 x 480, ColorDepth 2, whatever the screen (an 800 x 600 x 32-bit console
  answered it; neither XP's termsrv code nor its WinStation configuration in the registry holds
  these as constants, so they are the measured answer).
- WTSQuerySessionInformationA: the W answer, strings converted to the ANSI code page. XP sizes that
  copy as wcslen + 1 bytes, which cuts short a name in a double-byte code page (Japanese, Chinese,
  Korean); here it is sized by the conversion, so such a name arrives whole -- the same bytes as
  XP's in every single-byte code page.

**Now:** XP's design on Windows 2000's own events. XP's winlogon tells its terminal server who
logged on (winsta!WinStationNotifyLogon, the user's name and domain) and when they log off; the
WTS functions answer from what termsrv keeps. ExWinlogon -- ExWrapper's winlogon notification
package, which already records the session-change events (B15) -- records the same knowledge from
the same notifications: at logon (before the WTS_SESSION_LOGON event, so a service told of it finds
the user) the WLX_NOTIFICATION_INFO's UserName and Domain with the state WTSActive; at logoff (after
the event, as XP tells termsrv once the session has ended) the state WTSConnected. ExCore keeps it
(ExCoreRecordSessionUser / ExCoreReadSessionUser, core/exsession.c) in a VOLATILE key,
HKLM\SOFTWARE\ExWrapper\SessionChange\Session<id> (ConnectState, UserName, DomainName), gone at
the next restart as a terminal server's memory is; no key means the logon prompt. A logon writes
the names before the state and a logoff only the state, so a reader never pairs a state with the
wrong user without a lock. The augmented wtsapi32 REDIRECTS WTSEnumerateSessionsW / A and
WTSQuerySessionInformationW / A to ExAdvapi (exadvapi_wtssession.c; Windows 2000's own functions
at ordinal-only aliases 1100..1103), which answers a call about this machine
(WTS_CURRENT_SERVER_HANDLE) when it has no terminal server -- the test winsta.dll makes -- and
passes every other call (another server, a Windows 2000 server running Terminal Services) to the
original. Without a terminal server the console is the only session, 0.
Tests: `test/host/exadvapi_wtssession_hosttest.py` (the module under ASan/UBSan against a model of
XP's answers: every class 0..20 for sessions 0, 1, 77 and WTS_CURRENT_SESSION, callers in two
sessions, five records, both forms, single- and double-byte code pages, the pass-through and its
refusal without the alias, out of memory, no leak; 73 checks, two mutations of the module caught);
`test/wtssessiontest.c` (WTSSESS.EXE): 27 of 27 on XP SP3 and on Windows 2000 after upgrading
through the installer (3 of 16 before), every one of the 113 dumped answers byte for byte XP's but
the machine names and XP's unwritten address bytes; at the logon prompt after a logoff (the test
run as SYSTEM by `at`) the console is WTSConnected with no user, as on XP. AnyDesk's service no
longer logs "Could not enumerate sessions" (an XP -> Windows 2000 session with the mirror driver).
Upgrade acceptance run #74: WTSSESS 27 of 27 (in GOFFAES3, after ATTACHC), every other test as
before, and the uninstall check after it clean (2026-12-17).
Still Windows 2000's own: WTSLogoffSession and WTSDisconnectSession (without a terminal server
they answer ERROR_APP_WRONG_OS). AnyDesk looks them up but calls neither for its session actions --
measured with the kernel debugger on both systems (hardware breakpoints on both functions,
ExitWindowsEx, LockWorkStation and InitiateSystemShutdown(Ex)W; 2026-12-17): "Sign out user" is
ExitWindowsEx(EWX_LOGOFF) in AnyDesk's process in the user's session -- on Windows 2000 winlogon
logged the user off, AnyDesk restored the session at the logon prompt and kept it after the next
logon, as on XP; "Lock device" is LockWorkStation (the workstation locked on both); "Switch user",
offered only when the remote system has Fast User Switching, is LockWorkStation as well, which on
XP shows the Welcome screen -- Windows 2000 has neither, so AnyDesk lists it as "not supported"
there. "Restart remote device" and TCP tunnels were "not supported" with XP as the remote too.
For a program that does call WTSLogoffSession, XP SP3's way for the console (termsrv.dll
5.1.2600.5512 read with its symbols): WinStationResetWorker checks WINSTATION_RESET against the
session's security descriptor (SYSTEM and Administrators, plus the logged-on user, AddUserAce
0x3BF), then LogoffWinStation(EWX_FORCE) -> csrss's W32WinStationExitWindows -> win32k's
RemoteLogoff -> WM_LOGONNOTIFY(8, EWX_FORCE) to winlogon's SAS window; with bWait it waits up to
120 s for the console's logoff (ConsoleLogoffEvent, set by winlogon's logoff notification; the
timeout answers ERROR_GEN_FAILURE). Windows 2000's winlogon (5.0.2195.6997) handles that same
request -- its WM_LOGONNOTIFY case 8 is XP's -- so the function can be built on it.

### B18. After a change of the computer type, the augmentation must follow by itself -- OPEN (a later stage)
**Today.** Switching the computer type in Device Manager -- "ACPI Uniprocessor PC" to "ACPI
Multiprocessor PC" for a second processor, or any other pair (Standard PC, MPS Uniprocessor /
Multiprocessor PC, Advanced Configuration and Power Interface (ACPI) PC) -- makes hal.inf copy
Windows' builds of `ntdll.dll`, `kernel32.dll`, `winsrv.dll` and `win32k.sys` for that type over
the augmented ones (A10, "Several processors"). Windows keeps working, ExWrapper's other modules
keep loading, but the Windows XP functions that live in the augmented ntdll, kernel32 and winsrv
are gone until the user restarts and **runs ExWrapper's setup again**, which augments the new
builds and keeps them as the originals (README: "Several processors"). The uninstaller already
handles the switch (a file Windows put in system32 since the install stays, whatever its
version). Running setup by hand is a step a user can miss: a program that needs those functions
then fails to start with no hint why.

**Wanted: no step for the user.** The augmentation should follow the switch within the same
restart. Directions to weigh, all on Windows 2000's own mechanisms (no patch of hal.inf or of any
Windows file):
- *A class co-installer for the Computer device class* (`{4D36E966-E325-11CE-BFC1-08002BE10318}`,
  registered under `HKLM\SYSTEM\CurrentControlSet\Control\CoDeviceInstallers`): setupapi calls it
  around DIF_INSTALLDEVICE for the HAL change, after hal.inf's copy queue has put the new builds in
  place. Its post-processing would augment those builds from the recipe (the setup's own engine,
  `exaugment.c`), keep them as the new originals in the backups folder and in WFP's cache, and
  stage the augmented files for the restart the HAL change asks for anyway.
- *A check at every start* (ExNtos.sys's early setup turn, or a service): finding Windows' own
  ntdll / kernel32 / winsrv where the install left augmentations, augment them and replace them
  at the next restart -- simpler, but it needs a second restart, so only as a safety net under the
  co-installer (it also catches a file a hotfix replaced).
- The reverse switch, a hotfix that replaces the same files, and a HAL change made without
  Device Manager (boot.ini /KERNEL= /HAL=) must leave a machine that starts in every case.

---

### B19. Windows Vista's CreateEventEx / CreateMutexEx / CreateSemaphoreEx / CreateWaitableTimerEx -- DONE (Vista SP2's code over Windows 2000's object namespace, 2026-12-17)
`kernel32`: CreateEventExW / A, CreateMutexExW / A, CreateSemaphoreExW / A,
CreateWaitableTimerExW / A (`modules/exkernel/exkernel_createex.c`; the augmented kernel32
forwards the names to ExKernel). Vista's way to create or open a synchronization object with the
access the caller asks for -- CreateEvent and its siblings always ask for all access, which fails
on an existing object whose security grants less -- and with the kind and initial state as flags.

From Windows Vista SP2's kernel32 with Microsoft's symbols (CreateEventExW 77E3B5DB,
CreateMutexExW 77E3B769, CreateSemaphoreExW 77E0C059, CreateWaitableTimerExW 77DFA10C, the A
forms, BaseFormatObjectAttributes 77E3B1E9): an unknown flag fails first with
STATUS_INVALID_PARAMETER_3 (CreateSemaphoreEx, whose flags are reserved, with
STATUS_INVALID_PARAMETER_5); the object attributes name the session's named-object directory
with OBJ_OPENIF and take OBJ_INHERIT and the security descriptor from the security attributes,
and a failure to open that directory is the call's failure; NtCreateEvent / NtCreateMutant /
NtCreateSemaphore / NtCreateTimer get the caller's access (a NotificationEvent for
CREATE_EVENT_MANUAL_RESET, signaled for CREATE_EVENT_INITIAL_SET; owned for
CREATE_MUTEX_INITIAL_OWNER; a NotificationTimer for CREATE_WAITABLE_TIMER_MANUAL_RESET); the
last error is ERROR_ALREADY_EXISTS when the name existed, else 0; the A forms convert the name in
the thread's static Unicode string through the ANSI code page (ERROR_FILENAME_EXCED_RANGE when it
does not fit) -- right in every language's code page.

The namespace itself is the machine's, reached exactly as Windows 2000's CreateEventW reaches it
(kernel32 5.0.2195.7006: BaseGetNamedObjectDirectory 7C58EEBA, BaseFormatObjectAttributes
7C5988AF): the directory the base server names for the session (BASE_STATIC_SERVER_DATA's
NamedObjectDirectory -- \BaseNamedObjects, \Sessions\<n>\BaseNamedObjects under Terminal
Services), opened once under the PEB lock with READ_CONTROL and the four directory rights, its
"Restricted" subdirectory for a process that may not open it so; and under Terminal Services in
application mode, every event, mutex and semaphore name passed through tsappcmp.dll's
TermsrvFormatObjectName, which kernel32 loads at start-up (ExKernel looks it up at process
attach). So an object made by CreateEventExA is the one Windows 2000's CreateEventW / OpenEventA
find by the same name. Vista's own additions to the namespace -- private namespaces, the
session-0 isolation of services -- do not exist on Windows 2000.

Validated on Windows 2000 by VISTASYN.EXE's `createex` check (one and two processors): each
flag's object, Vista's flag checks, a SYNCHRONIZE-only handle that SetEvent refuses with
ERROR_ACCESS_DENIED, ERROR_ALREADY_EXISTS, one namespace with CreateEventW / OpenEventA / W, the
semaphore's count checks, both kinds of timer, an ANSI name too long.

### B20. Windows Vista's locale names, named-locale functions and preferred UI languages -- DONE (Vista SP2's code and data over Windows 2000's locale engine and MUI, 2026-12-17)
`kernel32`: LocaleNameToLCID, LCIDToLocaleName, IsValidLocaleName, GetUserDefaultLocaleName,
GetSystemDefaultLocaleName, ResolveLocaleName (Windows 7), EnumSystemLocalesEx, GetLocaleInfoEx,
GetCalendarInfoEx, CompareStringEx, LCMapStringEx, GetDateFormatEx, GetTimeFormatEx,
GetNumberFormatEx, GetCurrencyFormatEx, GetNLSVersion, GetNLSVersionEx,
Get{User,System,Thread}PreferredUILanguages, SetThreadPreferredUILanguages; and, for every locale
through GetLocaleInfoW / A, the locale types Windows XP and Vista added (LOCALE_IGEOID,
LOCALE_SNAME .. LOCALE_SLANGDISPLAYNAME), through GetCalendarInfoW / A the calendar types Vista
added (CAL_SSHORTESTDAYNAME1..7) (`modules/exnls/exnls_names.c`, `exnls_namedex.c`,
`exnls_uilang.c`; the augmented kernel32 forwards the new names to ExNls). Programs built for
Vista and later name their locales ("en-US", "de-DE_phoneb") and ask for the user's interface
languages by name.

**The foundation is Windows 2000's own locale engine.** Windows Vista's kernel32 (6.0.6002.18005,
read with Microsoft's symbols) keeps a record per locale in its locale.nls, looks a name up in its
name index (GetNamedLocaleHashNode 77E3A32F, GetWindowsLocaleDataByName 77E1AAB1) and then runs,
for GetLocaleInfoEx, CompareStringEx, the Get*FormatEx, exactly the worker its LCID twin runs.
Windows 2000's kernel32 has those workers, by LCID, for every locale it knows. So ExNls turns a
name into the LCID Vista gives it and calls Windows 2000's own function (through ExNls's LCID entry
point, which also answers Windows XP's invariant locale, the name ""), with Vista's own argument
checks in Vista's order before it -- GetDateFormatEx's 255-character picture limit and its
reading-order rule, GetNumberFormatEx refusing a value that is its own output buffer, LCMapStringEx
serving case and width mappings without a name from the invariant locale, and the rest. A name is
offered only for a locale Windows 2000 itself serves (ExNlsResolveLocale asks Windows 2000's
GetLocaleInfoW, after resolving LOCALE_USER_DEFAULT, LOCALE_SYSTEM_DEFAULT and a language-only
LCID as Windows 2000's own GetLocaleInfoW does, 7C5B1245): a Vista locale Windows 2000 lacks
("ps-AF") is an unknown name, as on a Vista without that locale -- nothing is made up. Every value
Windows 2000 has, the user's own settings included, is Windows 2000's: GetLocaleInfoEx(L"de-DE",
...) and GetLocaleInfoW(0x0407, ...) always agree on one machine.

**What Windows 2000 has no field for comes from Windows Vista SP2's data.** The locale names,
Vista's neutral-language table (LANGID <-> "en", "zh-Hant") and the locale types Windows 2000's
locale.nls has no field for -- LOCALE_SNAME, LOCALE_SDURATION, LOCALE_SKEYBOARDSTOINSTALL,
LOCALE_SSHORTESTDAYNAME1..7, LOCALE_SISO639LANGNAME2, LOCALE_SISO3166CTRYNAME2, LOCALE_SNAN,
LOCALE_SPOSINFINITY, LOCALE_SNEGINFINITY, LOCALE_SSCRIPTS, LOCALE_SPARENT,
LOCALE_SCONSOLEFALLBACKNAME, Windows XP's LOCALE_IGEOID, the calendars' CAL_SSHORTESTDAYNAME and
the locale whose sort a locale uses -- are in `modules/exnls/exnls_vista_locales.c`, which
`tools/gen_exnls_vista_locales.py` writes from the user's own Vista SP2 locale.nls (221 locales
with their sorts, 210 records, 117 neutral languages, 24 calendars), read at the record offsets
Vista's GetLocaleInfoHelper (77E3195B) reads them from. LOCALE_SLANGDISPLAYNAME is Vista's
fallback (GetFallbackLanguageName 77E9CF94: the English language name under an English user
interface, the native one under any other), from Windows 2000's own names -- Vista reads a
display name from its MUI string table first, which Windows 2000's kernel32 does not carry.

**The rest, as Vista has it.** LocaleNameToLCID / LCIDToLocaleName / IsValidLocaleName: Vista's
name rules (letters, digits, '-' and '_', at most 84; case ignored), its special names (NULL the
user's locale, "" the invariant, "!x-sys-default-locale" the system's) and errors.
GetUserDefaultLocaleName / GetSystemDefaultLocaleName name GetUserDefaultLCID /
GetSystemDefaultLCID with Vista's buffer errors (the user's: ERROR_CANNOT_COPY for a short buffer
from the session cache, ERROR_INSUFFICIENT_BUFFER when impersonating; the system's: no size query).
EnumSystemLocalesEx reads the Nls registry keys Windows 2000 has (Nls\Locale, its Alternate Sorts,
Language Groups) exactly as Vista reads them (Internal_EnumSystemLocales 77DF7039): the Windows
locales whose language group is installed, then the alternate sorts, by name, with
LOCALE_WINDOWS / LOCALE_ALTERNATE_SORTS, 0x040A counted as the sort es-ES_tradnl; Windows 2000 has
no custom locales for LOCALE_SUPPLEMENTAL. ResolveLocaleName is Windows 7's documented contract
over the same data: the longest prefix of the name that is a locale, or a neutral language taken to
its default locale as Vista's CheckSpecialLocales takes a language-only LCID (77E39ACC), else "".
GetNLSVersion(Ex): Vista's structure and flag checks; the version numbers are Windows 2000's sort
tables' (0x00050000: NT 5.0's tables, which carry no version of their own), and dwEffectiveId the
locale whose sort is used.

**Preferred UI languages over Windows 2000's MUI.** Vista's kernel32 checks the flags and calls
ntdll's RtlGet/SetXxxPreferredUILanguages, which build language lists from the kernel's MUI
registry information (ntdll 77F3E21F, 77F6ED7C, 77EFAABD, 77F04A58) and write them as a
multi-string (LdrpConvertLangFallbackListToMultiSz 77EFAD3D). Windows 2000's MUI has the same
sources: the installation's language (GetSystemDefaultUILanguage) and the user's
(GetUserDefaultUILanguage). The system's list is the former, the user's the latter; a thread's own
list is what SetThreadPreferredUILanguages gave it (up to five, any locale this machine serves,
kept in a TLS slot that ExNls frees when the thread ends); GetThreadPreferredUILanguages merges
thread, user and system lists without repeats and follows a language with its neutral parent as
Vista's RtlpAddNeutralToMergedList does (every language with MUI_MERGE_SYSTEM_FALLBACK, the
system's alone otherwise), and Vista's console filters replace a language a console cannot show by
its LOCALE_SCONSOLEFALLBACKNAME. Names or four upper-case hexadecimal digits, Vista's flag checks,
the size always returned, ERROR_INSUFFICIENT_BUFFER leaving an empty list behind.

**FindNLSString / FindNLSStringEx -- DONE (2026-12-21): Vista SP2's linguistic search, ported, over
Windows 2000's own sorting weights** (`modules/exnls/exnls_findnls.c`, `exnls_sorttables.c`; the
augmented kernel32 forwards both names to ExNls). The search finds a string inside another the way
the locale's sorting sees text ("e" + U+0301 where U+00E9 is, "ae" where U+00E6 is, and whatever the
comparison flags make equal); .NET 4's CompareInfo.IndexOf / LastIndexOf / IsPrefix / IsSuffix call
it on Vista and later.
* *The code is Vista's.* FindNLSString (77E3FB9B) and FindNLSStringEx (77E40233) check the locale,
  then the arguments (ERROR_INVALID_PARAMETER); FindNLSStringWorker (77E3FC15) checks the flags
  (ERROR_INVALID_FLAGS: SORT_STRINGSORT, two directions, NORM_IGNORECASE with LINGUISTIC_IGNORECASE,
  NORM_IGNORENONSPACE with LINGUISTIC_IGNOREDIACRITIC) and runs one of four searches,
  FindFirstIndexOfString (77E3FE63), FindLastIndexOfString (77E3E0D7), FindIfIsPrefix (77E400A0)
  and FindIfIsSuffix (77E3E38C), which walk source and value one sorting element at a time:
  a character's weight, a compression of two or three characters, one character of an expansion;
  ignorable characters skipped, combining marks adding their diacritic weight to the character
  before them, Japanese repeat and length marks taking the weight of the kana before them.
  LINGUISTIC_IGNORECASE / LINGUISTIC_IGNOREDIACRITIC apply to the script members up to 0x14, as in
  Vista. Vista's own quirks are kept: compressions are looked up at a cursor of their own (the
  candidate's start plus what earlier compressions took), FIND_ENDSWITH counts trailing ignorable
  characters into the position and the length, a match ending inside an expansion ends the whole
  search with -1.
* *The weights are Windows 2000's.* Every table is the one Windows 2000's own CompareStringW reads
  for the locale in this process: `exnls_sorttables.c` lets the genuine CompareStringW create the
  locale's sort section first, then maps the same named sections read-only ("\NLS\NlsSectionSortkey",
  "\NLS\NlsSectionSortTbls", and the per-locale "\NLS\NlsSectionSortkey%08X" csrss builds for a
  locale with exceptions or ideographs: Windows 2000's kernel32 5.0.2195.6688, GetNlsSectionName
  7C4F1191, CopyExceptionInfo 7C53652A). So FindNLSString finds exactly what CompareStringW calls
  equal, on every locale and every language edition. Vista's tables have the same layout with three
  differences the port follows (compressions marked by the case weight's two high bits, unsorted
  compression tables searched from the start, an expansion's entry number in the alphanumeric
  weight); Windows 2000 has no character of the script members Vista uses for old Hangul jamo (4)
  and CJK Extension A (5), so those two paths of Vista's do not apply.
* *Deviations, both by design.* Under NORM_IGNORENONSPACE Vista reads an expansion's entry number
  from the masked diacritic weight -- every expansion becomes entry 0, "AE" -- while Windows 2000
  keeps it in the alphanumeric weight, so here a character always expands to its own entry, as
  Windows 2000's CompareStringW expands it ("Straße" contains "ss" at 4, length 1). Vista searches
  Turkish and Azeri under NORM_LINGUISTIC_CASING in a sort of its own (sort ID 9); Windows 2000 has
  no such sort, so the locale's sort is used, and an LCID with sort ID 9 is refused as on Vista.
* *A locale this machine does not serve is refused,* as Windows 2000 refuses it: an alternate sort
  is served only while the registry's Nls\Locale\Alternate Sorts key lists it (Windows 2000's
  IsValidSortId, 7C536055), which the language group's setup does -- Hungarian technical (0x1040E)
  on an English Windows 2000 without the Central Europe group is ERROR_INVALID_PARAMETER for
  FindNLSString, has no name, and Windows 2000's own CompareStringW refuses it too.

**CompareStringEx / LCMapStringEx with Vista's linguistic flags -- DONE (2026-12-21): Vista SP2's
comparison and sort-key engines, ported, over Windows 2000's own sorting weights**
(`modules/exnls/exnls_linguistic.c`, `exnls_compare.c`, `exnls_sortkey.c`, with the tables of
`exnls_sorttables.c`). Vista added three comparison flags Windows 2000's CompareStringW /
LCMapStringW refuse with ERROR_INVALID_FLAGS: NORM_LINGUISTIC_CASING (.NET Framework 4 passes it
with every comparison, sort key and search it asks Windows for: CompareInfo.GetNativeCompareFlags),
LINGUISTIC_IGNORECASE and LINGUISTIC_IGNOREDIACRITIC (case and diacritics ignored only where the
script has them as linguistic properties: script members up to 0x14 -- Latin, Greek, Cyrillic,
Armenian, Hebrew, Arabic, Devanagari ...).
* *Vista's checks, in Vista's order.* CompareStringEx (77E401D3): the locale and both strings
  (ERROR_INVALID_PARAMETER), LOCALE_USE_CP_ACP dropped (CompareStringWorker 77E39C52), then
  LongCompareStringW's flag rules (any of 0xA7FCEFC8, NORM_IGNORECASE with LINGUISTIC_IGNORECASE,
  NORM_IGNORENONSPACE with LINGUISTIC_IGNOREDIACRITIC: ERROR_INVALID_FLAGS); a negative count is a
  NUL-terminated string. LCMapStringEx: LCMapStringWorker's (77E3B42D) argument checks (no source,
  a source count of 0, a negative destination count, no destination for a non-zero count, a mapping
  in place other than a pure case mapping) and its flag rules (0xB008E0C8 refused; comparison flags
  never beside a string mapping and, all but NORM_IGNORENONSPACE / NORM_IGNORESYMBOLS, only with
  LCMAP_SORTKEY; one of lower case / upper case / sort key; kana, width and Chinese mappings never
  two of a kind nor beside a key; the linguistic flags only with LCMAP_SORTKEY; LCMAP_LINGUISTIC_CASING
  only with a case mapping), Vista's own bit test for "two of a group" kept as Vista computes it.
* *NORM_LINGUISTIC_CASING chooses Vista's locale, nothing more:* CompareStringEx and LCMapStringEx
  pass it to GetNamedLocaleHashNode, which picks a variant sort for Turkish and Azeri (sort ID 9,
  their "i" and "I" not a case pair); LongCompareStringW and MapSortKey never read it again.
  Windows 2000 has no such variant, so the request sorts with the locale's own sort -- as
  FindNLSString does -- and the flag is removed before Windows 2000's routine sees it. Every request
  without a linguistic flag goes, unchanged, to the routine Windows 2000 has for it (ExNls's LCID
  entry points: the invariant locale, then Windows 2000's own CompareStringW / LCMapStringW), so what
  Windows 2000 sorted before, it sorts the same way now.
* *LINGUISTIC_IGNORECASE / LINGUISTIC_IGNOREDIACRITIC are Vista's engines.* They change the
  weights a comparison looks at, so Windows 2000's routines cannot serve them: a comparison runs
  the port of LongCompareStringW (77E378AF; `exnls_compare.c`: the two strings walked one sorting
  element at a time -- a character's weight, a compression of two or three characters (Hungarian's
  doubled ones included), one character of an expansion -- the first Unicode-weight difference
  deciding, diacritic (French: the last one), case, kana and punctuation differences remembered and
  deciding in Vista's order, combining marks adding their weight to the element before them,
  Japanese repeat and length marks taking the kana before them, the identical-prefix shortcut of
  locales without compressions), a sort key the port of MapSortKey (77E3D85D; `exnls_sortkey.c`:
  Vista's five sections -- Unicode weights, diacritics (trailing ones trimmed, French reversed),
  case, the kana rows, the word sort's special weights for punctuation -- the stack buffer for up
  to 0x40 characters, the process heap beyond, LCMAP_BYTEREV, ERROR_INSUFFICIENT_BUFFER as Vista
  measures). Korean sorts in Windows 2000's script order (Hangul before the other scripts: the order
  Windows 2000's InitKoreanWeights 7C4F1248 builds from sorttbls.nls's multiple-weights table, the
  same as Vista's InitKoreanWeights 77E14A9C), for every Korean locale (LANGID 0x0412), as Windows
  2000 applies it.
* *Deviations, by design.* (1) Vista's comparison does not stop at the end of its two-character
  expansion buffer: its stack holds the second side's buffer right before the first side's, then
  the two expansion counters, and a side that reads past its buffer reads those. With Windows 2000's
  tables that happens in Vietnamese, where U+00FE "thorn" expands to "th" and "th" is a compression
  (a letter of its own): the compression uses up the buffer, and Vista then compares the other
  side's counter or buffer instead of the rest of the string -- it finds thorn-"a" less than itself,
  which no sort can work with (.NET's Array.Sort reports such a comparer as inconsistent). The port
  sorts the expansion as Vista means it to: the compression uses up the expansion's characters and
  the comparison goes on with the rest of the string (thorn-"a" equals "tha" under
  LINGUISTIC_IGNORECASE). (2) No character of Windows 2000's tables has the script members of old
  Hangul jamo (4) and CJK Extension A (5), so those paths of Vista's are not part of the port.
  (3) The Turkish / Azeri linguistic-casing sort, above.

**CompareStringOrdinal, EnumDateFormatsExEx, EnumTimeFormatsEx, EnumCalendarInfoExEx -- DONE
(2026-12-21)** (`modules/exnls/exnls_ordinal.c`, `exnls_enumex.c`; the augmented kernel32 forwards
the four names to ExNls). Office 2010's MSO.DLL keeps a table of Vista's locale functions --
FindNLSStringEx, CompareStringOrdinal, CompareStringEx, EnumCalendarInfoExEx, EnumDateFormatsExEx,
EnumTimeFormatsEx, GetCalendarInfoEx, GetLocaleInfoEx, IsValidLocaleName, LocaleNameToLCID -- which
it fills on Vista and later (with the Windows XP version ExCompat shows it, it keeps the LCID
functions); programs built for Vista call them directly.
* *CompareStringOrdinal* is Vista SP2's code: kernel32's (77E37C30: bIgnoreCase FALSE or TRUE,
  neither string NULL, a count of -1 measured to the NUL, any other negative count refused -- all
  ERROR_INVALID_PARAMETER) over ntdll's RtlCompareUnicodeStrings (77F0BEF2: code units compared in
  order; at the first pair that differs, when ignoring case, both upper-cased -- 'a'..'z' minus
  0x20, everything above 'z' through the operating system's three-level upper-case table, everything
  below 'a' kept -- and compared again; else the lengths decide). The upper case is Windows 2000's
  own: ntdll's RtlUpcaseUnicodeChar (5.0.2195, 77F9DA38) applies exactly that rule to this machine's
  l_intl.nls table, the one its file system and registry compare names with.
* *The enumerations with an lParam* are Vista's workers (Internal_EnumDateFormats 77E43808,
  Internal_EnumTimeFormats 77E434E3, Internal_EnumCalendarInfo 77E43351) with the lParam passed
  along; Windows 2000 has the same workers over its own locale data -- the same checks, the same
  values in the same order, the same "only TRUE goes on" -- without the lParam. So ExNls checks a
  request as Vista does (an unknown name or no procedure, and for EnumCalendarInfoExEx a non-NULL
  lpReserved: ERROR_INVALID_PARAMETER; Vista's flag rules: ERROR_INVALID_FLAGS), turns the name into
  its LCID and runs Windows 2000's enumeration (ExNls's LCID entry points: the invariant locale too)
  with a procedure of its own that calls the caller's with the lParam. The lParam travels in a
  per-thread chain of contexts on the callers' stacks (a procedure may enumerate again), the
  innermost in a TLS slot ExNls takes the first time a program enumerates this way; the last error
  is left as the enumeration leaves it. Vista's calendar types CAL_SSHORTESTDAYNAME1..7, which
  Windows 2000's worker does not know, walk the locale's calendars with Windows 2000's own
  enumeration (CAL_ICALINTVALUE: the same calendars, order and calendar checks) and give each
  calendar's shortest day name as GetCalendarInfoEx does (Vista's data).
* *Validation.* `test/host/exnls_ordinal_vista_hosttest.py` runs Vista's CompareStringOrdinal and
  RtlCompareUnicodeStrings (Vista's ntdll loaded beside its kernel32, its upper-case table pointer
  given Windows 2000's l_intl.nls table) and the shipped ExNls.dll in the CPU emulator: 20,000
  cases -- ASCII, Latin-1, Greek, Cyrillic, Armenian, Georgian, the Turkish i's, full-width
  letters, no-case letters, surrogates, NULs; counts of -1, exact, shorter, 0 and invalid ones;
  bIgnoreCase FALSE, TRUE and other values; NULL strings -- identical, results and errors. On
  Windows 2000, VISTANLS's checks `ordinal` (CompareStringOrdinal against Windows 2000's own
  RtlCompareUnicodeString for every pair of 45 strings, with and without case, by count and by -1)
  and `enumex` (each enumeration by name against its LCID form in nine locales and the user's --
  values, calendars, order, the lParam with every call; CAL_SSHORTESTDAYNAME1..7 against
  GetCalendarInfoEx; a procedure's FALSE; an enumeration inside a procedure; Vista's errors). On the
  Windows 2000 SP4 + Rollup 1 VM after an upgrade through ExWrapperSetup, 2026-12-21: one processor
  and two processors, VISTANLS pass=14 fail=0 (4,995 ordinal comparisons; nine locales -- English,
  German, Japanese, Korean, Chinese (Taiwan), Thai, Arabic, Hebrew, the invariant -- and the user's
  enumerated), PINTEST pass=2, VISTASYN pass=20. Mutation testing of the ordinal comparison: the
  rule below 'a', the order of the lengths, the bIgnoreCase check and the counts each caught (the
  one survivor, 'z' upper-cased through the table, is equivalent: the table maps 'z' to 'Z').

**GetDurationFormat / GetDurationFormatEx -- DONE (2026-12-21)** (`modules/exnls/exnls_duration.c`;
the augmented kernel32 forwards both names to ExNls). A duration -- 100-nanosecond ticks, or a
SYSTEMTIME read as days, hours, minutes, seconds and milliseconds -- written with a picture ("h:mm:ss",
"d' days 'hh:mm", "ss.fff") or the locale's own (LOCALE_SDURATION, Vista's data). The port of Vista
SP2's code: GetDurationFormat (77EA1D58) / GetDurationFormatEx (77EA1DD9) check the locale, the
buffer, that the duration is given once (ERROR_INVALID_PARAMETER) and that no flag but
LOCALE_USE_CP_ACP is set (ERROR_INVALID_FLAGS); GetDurationFormatWorker (77EA1C85) turns a SYSTEMTIME
into ticks; ParseDuration (77EA1916) notes in a first pass which units the picture holds (a 'd' ends
the pass) and writes it in a second -- quoted text as it is, a run of a unit letter as that unit's
count with at least as many digits as the run, a unit kept below the next unit's size only when a
larger unit is in the picture, "f" the fraction of a second (its run the decimals, at most 9: the 7
of a tick, then zeros) -- through NlsPadInt64ToUnicodeStr (77EA16D8). Two deviations, both where
Vista writes past a buffer: a picture ending in literal text that exactly fills the caller's buffer
(Vista writes the NUL one character past it and returns one more than the buffer's size; here the
NUL must fit: ERROR_INSUFFICIENT_BUFFER), and unit runs of 44 to 64 letters (Vista's 64-character
stack buffer overflows and its cookie check ends the process; here the zero-padded number). The
64-bit divisions run in shifts and subtractions (the freestanding build has no __aulldiv).
`test/host/exnls_duration_vista_hosttest.py` runs Vista's GetDurationFormatWorker (its 64-bit
arithmetic and _ui64tow bound to Vista's ntdll) and the shipped ExNls.dll in the CPU emulator:
20,000 pictures (every unit letter in runs up to 43, separators, quoted text with doubled and
unclosed quotes, letters that are not units), tick counts of every size and SYSTEMTIMEs, buffers
measured, exact, short and large -- 86,347 calls identical (result, error, buffer), the 7,875 calls
of the first deviation answered with ERROR_INSUFFICIENT_BUFFER, the long runs zero-padded. VISTANLS's
check `duration`: the pictures of every unit with Vista's values, a SYSTEMTIME, the locale's own
picture by name and by LCID, Vista's errors -- on the Windows 2000 SP4 + Rollup 1 VM after an upgrade
through ExWrapperSetup, 2026-12-21: one processor and two processors, VISTANLS pass=15 fail=0.

The on-target test of Windows XP's invariant locale (`test/nlsinvarianttest.c`, NLSINV) expected
Windows XP's ERROR_INVALID_FLAGS for the locale and calendar types Windows Vista added, which ExNls
answers for every locale since these Vista functions came (above); upgrade acceptance run #78 showed
it (NLSINV pass=4 fail=98, every failure one of those types). It now expects Vista's answers for the
invariant locale there, the values `test/host/exnls_hosttest.py` holds ExNls to: NLSINV pass=6
fail=0 on one and two processors.

**Not yet** (Vista's locale functions no program in this project's test set has asked for):
GetUILanguageInfo (Vista's MUI registry records, which Windows 2000's MUI lays out otherwise),
GetStringScripts / VerifyScripts, the IDN and normalization functions (IdnToAscii, IdnToUnicode,
NormalizeString, IsNormalizedString: Vista's Unicode tables, which Windows 2000 lacks) and Vista's
calendar arithmetic (GetCalendarDaysInMonth, ConvertSystemTimeToCalDateTime, ...).

**Validation.** `test/host/exnls_hosttest.py` (2064 checks: Windows XP's invariant-locale record,
now with Vista's answers for the types Vista added, and every named function, resolution,
enumeration over a fake Nls registry, the UI-language lists, the thread list's life, no leak);
on Windows 2000, `test/vistanlstest.c` (VISTANLS.EXE: names; every locale Windows 2000 supports,
round trip and GetLocaleInfoEx == GetLocaleInfoW; Vista's types in W and A; the default names;
ResolveLocaleName; EnumSystemLocalesEx; the Ex formats against their LCID twins; the shortest day
names; GetNLSVersion(Ex); the UI-language lists) after installing through ExWrapperSetup, on the
Windows 2000 SP4 + Rollup 1 VM, 2026-12-17: one processor, pass=10 fail=0 (all 126 locales of
Windows 2000 named, 0 without a Vista name; 64 Windows locales, 3 alternate sorts); two processors,
pass=9 fail=1, the one failure the test's own expectation, since corrected (the one-processor run
above used the corrected test): with LOCALE_ALL, Vista applies LOCALE_WINDOWS's installed-group
test to the alternate sorts as well -- 77DF7039 keeps the flag for the whole call -- so LOCALE_ALL
lists only the sorts of installed language groups, which is what ExNls does. Run together with
PINTEST (pass=2) and VISTASYN (pass=20); the machines start, run and power down as before.

FindNLSString (2026-12-21) was compared with **Vista SP2's own search code** run in the CPU
emulator (`test/host/exnls_findnls_vista_hosttest.py`: Vista's kernel32 6.0.6002.18005 loaded with
ExNls.dll, Windows 2000's sort tables given to both -- to Vista's code as its locale node expects
them, to ExNls as csrss builds the sections): 77,953 searches in 27 locales (3,000 each: every
direction, every comparison flag, case, width, kana, ignorable characters, decomposed accents,
written-out expansions, the six CJK ideograph tables) identical, the shipped ExNls.dll 25,946 of
25,946 identical, 3,047 cases set aside by rule (NORM_IGNORENONSPACE with an expansion: the
deviation above) and the two by-design answers checked; mutation testing (the compression cursor,
the count of a match, the kana marks, the suffix's trailing characters, the kana vowel) -- each
mutant caught. `test/host/gen_findnls_target_cases.py` writes 600 of those cases with Vista's
answers into `test/findnls_cases.h` for VISTANLS's eleventh check, `findnls`, which runs each by
LCID and by name plus Vista's error cases. On the Windows 2000 SP4 + Rollup 1 VM after an upgrade
through ExWrapperSetup, 2026-12-21: one processor and two processors, VISTANLS pass=11 fail=0
(570 cases checked by LCID and by name, the 30 of Hungarian technical refused with their locale,
which an English Windows 2000 does not serve), PINTEST pass=2, VISTASYN pass=20.

The linguistic flags of CompareStringEx / LCMapStringEx (2026-12-21) were compared the same way
with **Vista SP2's own CompareStringWorker and LCMapStringWorker** (`test/host/exnls_linguistic_vista_hosttest.py`:
Vista's code reaching LongCompareStringW and MapSortKey with its fast paths, its argument and flag
checks and its byte reversal; Vista's locale node given the locale's reverse-diacritic flag and,
for Korean, the Korean sort flag; its table block the Korean script order built by Vista's own
InitKoreanWeights, which on Windows 2000's data is the order Windows 2000 builds; a process heap
for keys of more than 0x40 characters): in 28 locales -- every sort Windows 2000 treats apart,
the six CJK ideograph tables included -- 140,000 comparisons, 504,344 sort keys (each with room to
spare, exactly the room, a byte short and none) and 140,000 checks of LCMapStringEx's flags and
arguments identical, the strings drawn from each locale's compressions, expansions, kana with
their marks, combining marks, symbols, long strings (the heap path), NULs inside counted strings,
and letters whose twin differs only in diacritic or case on either side of the flags' reach
(Arabic, Devanagari; Bengali, Gurmukhi, Georgian; Hangul jamo); 653 comparisons of the Vietnamese
deviation (1) set aside and held to consistency instead (each string equal to itself, the two
orders opposite), and the deviation's own answers checked. Mutation testing: fourteen mutants
(the order of the remembered differences, the flags' reach, the Korean order in comparisons and
in the table, the remainder's symbols, the compression lengths' order, the expansion-compression
rule, a case mask, a kana row, French keys, the byte reversal, the refused flags, a group check,
the in-place check) -- each caught. `test/host/gen_linguistic_target_cases.py` writes 480
comparisons and 160 sort keys with Vista's answers into `test/linguistic_cases.h` for VISTANLS's
twelfth check, `linguistic`, which also checks NORM_LINGUISTIC_CASING against Windows 2000's own
CompareStringW / LCMapStringW (English, German, Turkish), the Vietnamese thorn, and Vista's flag
and buffer errors. On the Windows 2000 SP4 + Rollup 1 VM after an upgrade through ExWrapperSetup,
2026-12-21: one processor and two processors, VISTANLS pass=12 fail=0 (608 linguistic comparisons
and keys checked, the 32 of Hungarian technical refused with their locale), PINTEST pass=2,
VISTASYN pass=20; the machines start, run and power down as before.

### B21. Windows Vista's application recovery and restart -- DONE (Vista SP2's registration in ExKernel, its crash-time recovery and restart in ExWerFault, the AeDebug crash handler; 2026-12-21)
`kernel32`: RegisterApplicationRecoveryCallback, UnregisterApplicationRecoveryCallback,
GetApplicationRecoveryCallback, ApplicationRecoveryInProgress, ApplicationRecoveryFinished,
RegisterApplicationRestart, UnregisterApplicationRestart, GetApplicationRestartSettings and
WerpInitiateRemoteRecovery (`modules/exkernel/exkernel_apprecovery.c`; the augmented kernel32
forwards all nine to ExKernel), and the crash handler **ExWerFault.exe** (`modules/exwerfault/`),
which the installer makes the AeDebug debugger (`exwrapsetup.c` Section 10i). A program built for
Vista tells Windows how to save the user's work and how to start it again after a crash; a program
that imports these functions did not even start on Windows 2000.

**The registration is Vista's own** (kernel32 6.0.6002.18005, read with Microsoft's symbols:
RegisterApplicationRecoveryCallback 77E8F492, WerpRegisterRecovery 77EAF45C, WerpRegisterRestart
77E0BD88, WerpInitPEBStore 77E0B7AC, WerpGetHeaderFromProcess 77EAF9C2, WerpGetRestartCommandLine
77EAFC29, WerpGetRecoveryRoutine 77EAFD7B, WerpRecoveryInProgress 77EAFF49, WerpRecoveryFinished
77EAFFFF, WerpInitiateRecovery 77EB0169, ...). Everything lives in one 0x10C8-byte block of the
program's own memory that the PEB points to (PEB.WerRegistrationData, offset 0x230;
`include/exwer.h`): the restart command line (up to 2047 characters, Vista SP2's limit) and flags,
the callback encoded with RtlEncodeSystemPointer, its parameter, ping interval (0 = 5 s, more than
5 minutes refused) and flags, and three events -- "alive" (auto-reset, ApplicationRecoveryInProgress),
"finished" (ApplicationRecoveryFinished), "cancel" -- all changed under the PEB lock, taken in four
tries a quarter second apart. Vista's results are kept (E_INVALIDARG, HRESULT_FROM_WIN32
(ERROR_NOT_FOUND) with nothing registered, the size query that answers S_OK without a buffer and
ERROR_INSUFFICIENT_BUFFER with a short one, S_FALSE from GetApplicationRecoveryCallback without a
callback, ERROR_INVALID_STATE for a registration during a recovery, E_FAIL from
ApplicationRecoveryInProgress outside one). **Windows 2000's PEB** is 0x1E8 bytes long, but its
kernel commits the PEB as a whole zero-filled page and nothing in Windows 2000 touches offset 0x230,
so the block is kept exactly where Vista's readers look for it; the PEB lock is Windows 2000's own
FastPebLock (Vista's RtlTryAcquirePebLock is RtlTryEnterCriticalSection on it); the encoded callback
decodes in another process through the machine's cookie (A17).

**The crash handler.** Windows 2000's UnhandledExceptionFilter (kernel32 5.0.2195.6688, 7C51BD2B)
starts the AeDebug "Debugger" -- at once when "Auto" is "1", from the Cancel button of its
"Application Error" message otherwise -- formatted with the process ID and an inheritable event, on
"Winsta0\Default", and leaves the crashed thread waiting on the event. The installer makes
ExWerFault that debugger (`"<install dir>\ExWerFault.exe" -p %ld -e %ld`) and records what was there
(SOFTWARE\ExWrapper\AeDebug; an upgrade keeps the first record; the uninstall puts it back while
the key still names ExWerFault). ExWerFault does what Windows Vista's error reporting does, in
Vista's order (Vista's UnhandledExceptionFilter 77E8FD89 reports first and turns to the AeDebug
debugger only for "Debug"):
* *Recovery* (wer.dll's CWatson::DefaultDocRecoveryHandler 71453666, WerpDoRecovery 7149BB37,
  DuplicateRecoveryHandles 7149BA3B, InitiateRecovery 7149B95E): the program's events duplicated, a
  thread started in the program at WerpInitiateRemoteRecovery (found in the crashed program's own
  module list, not assumed at this process's address), then one ping interval at a time: "alive"
  waits another, "finished" or the program's end is done, the window's Cancel sets the program's
  "cancel" and allows one more interval (ERROR_CANCELLED), an interval without a sign of life ends
  it (ERROR_TIMEOUT). The window is Vista's: "<program> is attempting to recover your
  information..." (`include/exlang.h`, 15 languages) with the program's FileDescription and icon,
  a stepped progress bar (Windows 2000's has no marquee) and a Cancel button named by user32's own
  MB_GetString.
* *The restart registration* read after the recovery (which may change it) and before the program
  ends, as Vista reads it (CWatson::SaveRestartCmdLine, WerpRestartApplication); the token and DACL
  taken while it runs.
* *The hand-over* to what Windows 2000 was set to do: the previous debugger started as
  UnhandledExceptionFilter starts it (same process ID and event -- the event is inherited with the
  same value), so Dr. Watson attaches, logs and ends the program as always; with no debugger before,
  Windows 2000's "Application Error" message, worded as winsrv words it from the same localized
  message tables (ntdll's status messages, winsrv's "Click on OK to terminate the program"), with
  the program's name in the title -- ExWerFault attaches as the debugger for that (Windows 2000's
  DebugActiveProcess, 7C50DDFB, returns before the attach is done: the crashed thread is let go at
  the attach breakpoint, as Dr. Watson does, or a few seconds after the "create process" event)
  and ends the program with the exception's code. When Windows 2000 asked the user and the user
  chose to debug, the previous debugger gets the program untouched.
* *The restart* (UtilOkToRestartForFlagsAndType 7149D007, UtilCheckProcessExecutionTimeForRestart
  7149DC46, WerpRestartApplication 7143CDE3) once the program has ended without a debugger session
  (Dr. Watson counts as none): not with RESTART_NO_CRASH, only after it ran longer than
  RestartRunTime (HKLM, else HKCU "Software\Microsoft\Windows\Windows Error Reporting", 60 s by
  default, unless the flags carry 0x80000000), with `"<program>" <arguments>`, its folder as the
  current directory, the user's environment block and the program's DACL. ExWerFault runs with the
  crashed program's own token, so CreateProcessW gives the new process what Vista's
  CreateProcessAsUserW gives it, without the privilege that call needs; the new process gets the
  default error mode, not ExWerFault's SEM_NOGPFAULTERRORBOX (which makes a crash of the handler
  itself start no second handler).

**Where this port differs, and why.** WerpRegisterRecovery keeps the PEB lock when allocating the
block fails; this port releases it. GetApplicationRecoveryCallback without a callback hands back
RtlDecodeSystemPointer(0) on Vista -- the machine's cookie itself; this port gives NULL.
WerpInitiateRecovery calls whatever the encoded pointer decodes to (NULL after an unregistration);
this port does not call NULL. Vista waits for "alive"/"finished" only and waits out the ping
interval after a callback that returns without ApplicationRecoveryFinished; once the callback has
returned neither event can be set any more, so this port also waits for the recovery thread.

**Validation.** WERTEST (`test/werrecoverytest.c`, eight checks; `WERTEST.EXE report` runs one) on
the Windows 2000 VM after an upgrade through ExWrapperSetup, on one processor and on two: Vista's
block (PEB offset 0x230 free before the first registration, the 0x10C8-byte block with
PEB_SIGNATURE after it); the registration functions' results and limits as Vista SP2's code gives
them; the machine's cookie (A17); another process's registration read and its callback decoded; a
recovery started remotely at WerpInitiateRemoteRecovery (the parameter, "alive", the cancel,
ApplicationRecoveryFinished); and two real crashes handled by ExWerFault -- with Dr. Watson as the
previous debugger (the callback ran in the crashed program, Dr. Watson ended it with the
exception's code, 0xC0000005, and the program was started again with its registered command line,
`"<program>" /restarted <folder>`), and with no previous debugger (Windows 2000's own message,
"WERTEST.EXE - Application Error", 'The instruction at "0x00401116" referenced memory at
"0x00000000". The memory could not be "written".' and "Click on OK to terminate the program", its
button clicked as a user clicks it -- Windows 2000 gives the button of an MB_OK message box the ID
IDCANCEL, so that Esc and the close box press it -- then the end with 0xC0000005 and the restart).
While the box was up, ExWerFault was also read live over QEMU's gdb stub: one thread, waiting in
win32k for its next message (WrUserRequest) under user32's dialog loop, and answering sent messages. The installer's transcript shows "Windows
Vista application recovery and restart ... Done"; after it AeDebug's Debugger is
`"C:\Program Files\ExWrapper\ExWerFault.exe" -p %ld -e %ld` and the record holds Windows 2000's
`drwtsn32 -p %ld -e %ld -g`. The uninstall check compares AeDebug's Debugger and Auto with the
clean image's (`harness/uninstall_offline_check.py`).

**Not yet (OPEN):** recovery and restart after a *hang* (RESTART_NO_HANG): Windows 2000 ends a
program that does not respond in csrss (winsrv's "This program is not responding" / End Task), with
no AeDebug-like hook -- it needs a winsrv-side change (the console server extension of B14 shows
the way); restarts after a patch or a reboot (RESTART_NO_PATCH / RESTART_NO_REBOOT) belong to
Vista's Restart Manager (rstrtmgr.dll), which Windows 2000 does not have; WerRegisterFile,
WerRegisterMemoryBlock, WerSetFlags, WerGetFlags and the Unregister forms add to an error report
that Windows 2000 does not make (the block's bytes for them stay zero).

### B22. Windows XP's HTTP Server API (httpapi.dll and http.sys from the user's XP media) -- DONE (2026-12-22)
The HTTP Server API is Windows XP SP3's own httpapi.dll over its own http.sys, which ExWrapper's installer takes
from the user's Windows XP media (into `xpsys\` and `xpsys\drivers\`, never shipped) and puts into system32 and
system32\drivers; it creates the demand-start driver service "HTTP" as Windows XP has it (Type 1, Start 3,
ImagePath `System32\Drivers\HTTP.sys` -- relative, whatever the Windows folder is called) when ExWrapper holds
http.sys and no such service exists, and removes it at uninstall (`exwrapsetup.c` Section 10j). httpapi.dll starts
the driver itself (HttpApiTryToStartDriver: StartService of "HTTP"). What the driver needs of the kernel is A19's
exports and A20's events; httpapi.dll's one Windows XP import Windows 2000's ntdll lacked, RtlInitUnicodeStringEx,
is now Windows XP's code (`exntdll.c`: a string too long for a UNICODE_STRING refused with STATUS_NAME_TOO_LONG).
`test/httpapitest.c` (HTTPAPIT.EXE): the service started as httpapi.dll starts it, HttpInitialize, a URL
reservation round trip (HttpSetServiceConfiguration with an SDDL, the query, the delete), a request queue, a URL
added, one loopback HTTP request received and answered (verb, raw URL, cooked path, the response's status line,
body and content type), the URL removed, HttpTerminate -- Windows XP SP3: 22 of 22; Windows 2000: 22 of 22 on a
machine upgraded through the installer (diagnostic run of 2026-12-22, and upgrade acceptance run #88).

**The service's configuration store comes with the service.** In upgrade acceptance runs #86 and #87 the
reservation and add-url steps answered ERROR_INVALID_PARAMETER on the driver's first start, and passed on a
machine where it had started before. The machine's System log had the reason: HTTP event 15009, "An error
occured while initializing namespace reservations", with status 0xC0000034 (STATUS_OBJECT_NAME_NOT_FOUND) in its
data -- the message is in xpsp2res.dll, HTTP's EventMessageFile on Windows XP. http.sys reads the namespace
reservations from `Services\HTTP\Parameters\UrlAclInfo` when it starts, and until it is started again refuses
every reservation and every URL a program registers when that failed. Windows XP's setup creates the store with the
service (Parameters\SslBindingInfo and Parameters\UrlAclInfo, see Windows XP SP3's SYSTEM hive); Windows XP's
httpapi.dll creates the same keys in HttpInitialize(HTTP_INITIALIZE_CONFIG) (InitializeConfigurationGlobals:
RegCreateKeyExW of SslBindingInfo, of the volatile Synchronize and of UrlAclInfo) -- but only after it has opened,
and so started, the driver. The installer now creates both keys when it creates the service, and when it keeps the
service it created in an earlier installation (`CreateHttpConfigurationStore`, Section 10j); they go with the
service at uninstall. Upgrade acceptance run #88: HTTPAPIT 22 of 22 on the first start.

### B23. Windows XP's catalog removal: CryptCATAdminRemoveCatalog, CryptCATAdminResolveCatalogPath (ExTrust) -- DONE (2026-12-22)
Windows XP's package installer (update.exe 6.3.4.0, which installs the Windows Imaging Component of .NET 3.0 and
4.0) trusts its INF by installing the INF's catalog (SetupCopyOEMInf) and removes the catalog again with
CryptCATAdminRemoveCatalog; when wintrust lacks that name it falls back to an `empty.cat` XP packages do not carry
(IsEmptyCatNeeded), and the install ends in 1603. The new module **ExTrust.dll** (`modules/extrust/`) gives the
augmented wintrust Windows XP's two functions over Windows 2000's own catalog store (CatRoot and its CB databases:
SYSMAST, CATMAST, HASHMAST):
- **CryptCATAdminRemoveCatalog** -- Windows XP's rules (Client_SSCatDBDeleteCatalog / s_SSCatDBDeleteCatalog,
  cryptsvc): the administrator context checked, a NULL name RPC_X_NULL_REF_POINTER, the flags ignored, the path
  the subsystem folder plus the name as given; the hash index rewritten without the catalog
  (CatalogCompactHashDatabase, Windows 2000's own export, which a catalog context still open elsewhere can keep
  from replacing the files), the file deleted -- or, when it is in use, renamed to a TMP file in CatRoot and deleted
  at the next restart, as XP moves an in-use catalog aside --; success unless the file stays and the index could
  not be rewritten.
- **CryptCATAdminResolveCatalogPath** -- XP's argument checks (87) and its MAX_PATH bound (8).
- **CryptCATAdminEnumCatalogFromHash**, redirected (the original at alias ordinal 1100): Windows 2000 answers from
  the hash index alone, so an index entry whose catalog file is gone would still be returned; Windows XP opens each
  candidate catalog and passes a missing one by -- ExTrust does the same, so a removed catalog no longer vouches for
  anything whether or not the index could be rewritten.
`test/catremovetest.c` (CATRMT.EXE): a genuine catalog added to the driver catalogs under a test name, resolved,
removed (file gone, the hash no longer leading to it, the original catalog still answering) and XP's edge answers --
Windows XP SP3 25 of 25; Windows 2000 (acceptance run #86) 25 of 25.

### B24. Windows XP's RpcServerUnregisterIfEx -- DONE (ExRpcrt4 over Windows 2000's RPC runtime, 2026-12-22)
The .NET Framework's WPF imports it statically: milcore.dll (3.0) and WPFFontCache_v0400.exe (4.0) could not
load without it. Windows XP's (rpcrt4 77EB8FE1): PerformRpcInitialization, a NULL interface refused (87),
RpcServerUnregisterIf(IfSpec, MgrType, wait for the calls), then on every connection-oriented and local address,
on every association, the interface's strict context handles (guard &IfSpec->InterfaceId) destroyed
(DestroyContextHandlesForGuard): one no call holds run down when asked (under RpcTryExcept with
I_RpcExceptionFilter) and freed, one a call holds run down -- always -- and freed when the last call lets it go;
datagram addresses are passed by. `modules/exrpcrt4/exrpcrt4_unregister.c` is that walk over Windows 2000 Update
Rollup 1's runtime (rpcrt4 5.0.2195.7020, the one rpcrt4 the augmented set is built from): GlobalRpcServer's
address dictionary under the server mutex, an OSF address's eight association buckets and an LRPC address's
association dictionary under their locks, each association held (its reference count raised) while visited and
given back through Windows 2000's own release (OSF_ASSOCIATION::RemoveConnection,
LRPC_ADDRESS::DereferenceAssociation), the NDR's association context (I_RPC_MUTEX and a list of 48h-byte records:
guard +10h, rundown +0Ch, the serialization lock +28h, the calls holding it +30h) changed under its mutex as the NDR
changes it, a record freed as the NDR frees one. A record a call still holds keeps its place with its guard
replaced by a marker of the call (no new call can take it) and is run down and freed as soon as the last holder
lets go -- the moment XP's FinishUsingContextHandle runs it down. The walk runs only after checking the running
rpcrt4's version, the first bytes of the runtime routines it calls and each object's vtable; the rundown's
exception filter is a new ExCore service, ExCoreGuardedCallFiltered (`__except (filter(code))`).
`test/rpcunregistertest.c` (RPCUNRT.EXE): an RPC server and its own client on ncalrpc and on loopback TCP (NTLM),
hand-written stubs driving the NDR's context-handle routines: two strict handles and a non-strict one on interface
A, a strict one on interface B; after RpcServerUnregisterIfEx(A, NULL, TRUE) exactly A's strict handles are run
down, B's and the non-strict one still answer, A's strict ones are gone (RPC_X_SS_CONTEXT_MISMATCH) once A is
registered again; with FALSE the handles go without rundown; the argument checks (87, RPC_S_UNKNOWN_IF,
RPC_S_UNKNOWN_MGR_TYPE). Windows XP SP3: 40 of 40; Windows 2000 (diagnostic run of 2026-12-22): every local check
passes (an unregistered interface's call is refused with ERROR_ACCESS_DENIED by Windows 2000 SP4's hardened
runtime, RPC_S_UNKNOWN_IF on XP -- either a refusal); the TCP half, authenticated since, is checked in the next run.

### B25. Windows XP's LogonUserExW / LogonUserExA -- DONE (ExAdvapi, Windows XP's code, 2026-12-22)
`modules/exadvapi/exadvapi_logon.c` is Windows XP's LogonUserCommonW / LogonUserCommonA and L32pLogonUser
(advapi32 77DF45B6 / 77E10EB6 / 77DF4762), with L32pInitLsa, L32GetDefaultDomainName, L32FindLogonSid and
L32pNotifyMpr: the default provider (Negotiate, or MSV1_0 for a name with neither domain nor '@'), the logon types
XP takes (proxy refused), one untrusted LSA connection for the process, the results cleared first, a profile
pointer without its length refused, "." as the account domain, the logon SID and LOCAL named to the LSA as Windows
2000's own LogonUser names them (L32CreateLogonSid: S-1-5-5-x-y from a fresh LUID, and S-1-2-0 -- Windows XP's LSA
adds both itself, Windows 2000's only what the caller names), MSV1_0's network logon block with the password in
clear and in upper-case OEM (14 characters at most) or the interactive block, the token source "Advapi  ", the
origin "LogonUser API", the block wiped after the call, the network providers told of the logon, the profile
buffer, the logon SID (the token's SE_GROUP_LOGON_ID group, a LocalAlloc copy) and the quota limits given back,
STATUS_ACCOUNT_RESTRICTION answered with the sub-status. The augmented advapi32 exports both names.
**Windows 2000's LSA asks more of the caller than Windows XP's**: its LsaLogonUser serves only a client holding
the TCB privilege (LsapAuApiDispatchLogonUser, lsasrv 5.0.2195: STATUS_ACCESS_DENIED otherwise), Windows XP's
anyone with valid credentials -- the code is XP's, the LSA's verdict the machine's; giving every caller XP's
answer means a logon broker in a service holding the privilege (OPEN, a later stage). The service accounts go
through ExW2kSvc's package as before.
`test/logonuserextest.c` (LOGONEXT.EXE) runs its checks as LocalSystem from a temporary service of its own: a
temporary local account logged on interactively (token, S-1-5-5-x-y logon SID equal to the token's, the
MSV1_0_INTERACTIVE_PROFILE freed by LsaFreeReturnBuffer, quota limits) and on the network (the LM 2.0 profile),
without a token pointer, through the ANSI function, and XP's refusals (wrong password 1326, the proxy type, an
unknown provider, an empty user, a profile pointer without its length: 87); the administrator's own attempt is
reported (XP: success; Windows 2000: ERROR_ACCESS_DENIED). Windows XP SP3: 16 of 16 in the service.

### B26. Windows Installer 4.5's own messages: the resource where msi.dll's MUI loader looks -- DONE (installer, 2026-12-22)
**Symptom:** the .NET Framework 4 setup (`/q /norestart`) restarted the machine in the middle of its chain: its
Client Profile MSI replaced a file in use (mscoree.dll, held by the .NET 2.0 optimisation service after the 3.0
setup) and ended with "MainEngineThread is returning 1641" (Windows Installer initiated the restart, events 1038
and 1005), the Extended part never installed. The chainer runs every MSI with its own user interface
(MsiSetExternalUIRecord, the installer's own interface set to none) and answers the installer's Yes/No restart
question "No" (its MsiExternalUiHandler::UiHandler returns IDNO for INSTALLMESSAGE_USER), so on Windows XP the MSI
returns 3010 and the chainer reports it.
**What happened, read live** (gdb on the Windows 2000 machine; msi.dll 4.5.6001.22159 with its symbols):
CMsiEngine::Terminate posts message 1703 with imtUser | imtYesNo (0x03000004) -- but CMsiEngine::Message takes a
message's buttons away when it has no text for it (`imt &= 0xFF000000` and the answer forced to 0 when neither the
package's Error table nor msi.dll's resources give the message's template), so the chainer's handler got
0x03000000, a question without buttons, and the installer took "no answer" as yes. msi.dll had no text for any of
its own messages: its strings are in msimsg.dll.<locale>.mui beside a resource-less msimsg.dll, loaded by the
downlevel MUI loader msi.dll carries for Windows XP and 2000 (LoadMUILibraryW -> LoadMUIFile / MapMUIFile), which
for a language looks only at `system32\MUI\<language id, %04hx>\MsiMsg.dll.mui` -- traced: MUI\0409, MUI\0009, then
msimsg.dll itself -- and beside msimsg.dll only for the neutral language; ExWrapper's installer had put the resource
beside msimsg.dll alone. msi.dll asks in turn for the package's language, the user's UI language, the system's
default language, English (0009) and the neutral language (MsiSwitchLanguage); the service that runs the
installations asks with the system's UI language. (The 2026-12-01 bring-up had seen these MUI\0409|0009 misses in a
trace of object names and taken them for harmless.) Every message Windows Installer formats from its own resources
was without text: the logs show raw "1: 1703 2: <product>" lines, a string-based external handler got empty action
texts, an error dialog of a full-UI installation would have been blank.
**Fix (ExWrapperSetup, Section 10b):** the resource for the running Windows' language -- English when the package
has none for it -- goes into `system32\MUI\<the system's default UI language>\msimsg.dll.mui`, and into the
installing user's UI language's folder too when that differs (a Windows 2000 MUI installation) and the package has
the language; the copy beside msimsg.dll stays as the neutral language's. Folders the install creates are recorded
and removed at uninstall with the files. Windows 2000's own MUI layout is the same folder scheme.
`test/msiuitest.c` (MSIUI.EXE, with MSIUI1.MSI and MSIUI2.MSI built from `test/msiui/` by msitools' msibuild):
installs, with the installer's own interface set to none, through a record handler and a string handler -- the
service's ActionStart of WriteRegistryValues / RemoveRegistryValues and its progress reach the handler -- and a
package with ScheduleReboot whose restart question the handler answers No: message 1703 received with its Yes/No
buttons and the result 3010. Windows XP SP3 (MSI 3.1): 12 of 12. Windows 2000 with ExWrapper before the fix: the
restart question arrived as 0x03000000 and the machine restarted; with the resource in MUI\0409, and with the
installer placing it: 12 of 12.

### B27. Windows XP SP2's AddPrinterDriverEx flag APD_COPY_FROM_DIRECTORY, and Windows XP's x64 print environment -- DONE (ExSpool, installer, 2026-12-22)
The .NET Framework 3.0 XPS pack's `printfilterpipelinesvc.exe /RegServer <source>` (DownLevelSupport, read with its
imports) installs the XPS Document Writer in six steps: the port XPSPort: (OpenPrinter ",XcvMonitor Local Port",
XcvDataW AddPort); the driver -- AddPrinterDriverExW(NULL, 3, {"Microsoft XPS Document Writer", mxdwdrv.dll,
mxdwdui.gpd, unidrvui.dll, unidrv.hlp, its dependent files -- every one "<source>\..\<name>"}, APD_COPY_NEW_FILES |
APD_COPY_FROM_DIRECTORY); the printer (AddPrinterW, WinPrint, RAW; ERROR_PRINTER_ALREADY_EXISTS is fine); the pack's
files into spool\XPSEP\<arch>; msxpsdrv.inf into inf and SetupCopyOEMInf; then for "Windows NT x86" and "Windows x64"
the filter pipeline print processor -- GetPrintProcessorDirectory, the spooler (and the cluster service) stopped
for the copy and started again, AddPrintProcessorW("MS_XPS"), whose ERROR_PRINT_PROCESSOR_ALREADY_INSTALLED and
ERROR_INVALID_ENVIRONMENT it accepts. On Windows 2000 it stopped at the second step and answered 2.
* **APD_COPY_FROM_DIRECTORY (0x10)**, Windows XP SP2's: the files taken from where the DRIVER_INFO names them.
  XP's localspl.dll (5.1.2600.5512, with its symbols): LocalAddPrinterDriverEx passes `bUseScratchDir =
  !(flags & 0x10)` to SplAddPrinterDriverEx; ValidateDriverInfo accepts levels 2, 3, 4 and 6 and, with the flag,
  the driver and configuration files only when local (IsLocalFile: not "\\server\..." or the server is this
  machine, CheckMyName -- its NetBIOS name, DNS names and addresses), else ERROR_INVALID_PARAMETER;
  CreateInternalDriverFileArray opens each file in the scratch directory by its name (GetFileNameInScratchDir)
  or, with the flag, at its own path as the caller; the rest is the same. Windows 2000's spooler always reads the
  scratch directory, so ExSpool (`exspool_driver.c`; the augmented winspool.drv repoints AddPrinterDriverExW / A,
  Windows 2000's own kept at aliases 1100 / 1101) applies XP's checks, copies every file the DRIVER_INFO names
  with a folder into the scratch directory as the caller (a name met twice once; the scratch directory's own file,
  by file identity, left; a file of that name already there set aside and put back), calls Windows 2000's own
  function without the flag, removes the copies, and answers with Windows 2000's result and last error. Without
  the flag, and for a remote spooler (whose flag it is), Windows 2000's own function. The ANSI function makes the
  strings wide in the ANSI code page first, as winspool's own does before its call to the spooler.
* **"Windows x64"**: the spooler's environments are its registry list (Control\Print\Environments, read at start;
  Windows 2000's localspl.dll has no list of its own -- even "Windows NT x86"'s folder W32X86 comes from there).
  Windows 2000's setup lists Windows 4.0, NT x86, Alpha, MIPS, PowerPC and IA64; Windows XP SP3's lists "Windows
  x64" (Directory x64) too, and the XPS pack's last step asks GetPrintProcessorDirectory for it. The installer lists
  it as XP's registry has it (Section 10k). Windows 2000's own LoadPrintProcessor checks a foreign environment's
  print processor file (CheckFilePlatform: an AMD64 image is accepted for an environment it does not know) and
  registers it without loading it, where Windows XP's SplAddPrintProcessor refuses every environment but its own
  (ERROR_INVALID_ENVIRONMENT, which the XPS pack accepts) -- Windows 2000's own behaviour, kept.
`test/printdrivertest.c` (PRNDRV.EXE): Windows' own "Generic / Text Only" driver's files installed under a test
name from a folder of their own with APD_COPY_NEW_FILES | APD_COPY_FROM_DIRECTORY, through the wide and the ANSI
function (the driver listed, the test's own dependent file in the version directory, the scratch directory and a
file another installation left there unchanged), removed again; a driver file on another machine's share
(ERROR_INVALID_PARAMETER) and level 5 (ERROR_INVALID_LEVEL); the same files without the flag are reported
(ERROR_FILE_NOT_FOUND on both). Windows XP SP3: 15 of 15; Windows 2000 with ExWrapper: 15 of 15, the same answers.
(Removing a driver with DPD_DELETE_UNUSED_FILES takes a same-named file out of the scratch directory too -- Windows
XP SP3's spooler and Windows 2000's alike -- so the test puts the other installation's file back before the ANSI
call.)

### B28. The XPS Document Writer prints on Windows 2000: the module policy names a product by its build -- DONE (ExCompat, ExVersion, installer, 2026-12-22)
With B27 the .NET Framework 3.0 XPS pack installs the "Microsoft XPS Document Writer", but every CreateDC of the
printer failed with ERROR_BAD_DRIVER_LEVEL (119), so no program could print to it. Traced on the .NET machine:
* **win32k:** Windows 2000's printer DC code (RU1 win32k.sys, the driver load in its hdcOpenDCW) chooses between a
  user-mode printer driver (UMPD) and a kernel-mode one, and sets 119 when the load fails. Watched live with two
  hardware breakpoints (the choice and the failure): UMPD flag 0, driver `...\spool\DRIVERS\W32X86\3\mxdwdrv.dll`
  -- GDI asked the kernel to load the XPS driver as a kernel-mode printer driver, which a user-mode DLL is not.
* **The spooler said so.** GetPrinterDriver level 5 gave dwDriverAttributes 1 (DRIVER_KERNELMODE). Windows 2000's
  localspl.dll (5.0.2195.7036, read with capstone) decides it as Windows XP's does (XP's IsKMPD /
  CheckDriverAttributes, read with its symbols): LoadLibraryEx(driver, LOAD_WITH_ALTERED_SEARCH_PATH),
  GetProcAddress "DrvQueryDriverInfo", DrvQueryDriverInfo(DRVQUERY_USERMODE, &value, 4, &size) -- user mode only when
  it answers 1; a DLL that does not load, or has no such entry, is a kernel-mode driver (the INIDRIVER's attribute
  1 or 2, kept until the spooler restarts; XP computes it when first asked, IniDriverIsKMPD).
* **mxdwdrv.dll did not load:** ERROR_DLL_INIT_FAILED (1114), in any process. Its DllMain (6.0.5824.16384, read with
  its symbols) calls Is_WinXP_SP2_or_Later -- VerifyVersionInfoW({5, 1, service pack 2}, VER_MAJORVERSION |
  VER_MINORVERSION | VER_SERVICEPACKMAJOR, VerSetConditionMask's VER_GREATER_EQUAL for each) -- and returns FALSE
  below Windows XP SP2.
* **Fix: the module policy names a product by its build.** Every module of the pack carries product version
  6.0.5824.16384 (mxdwdrv, mxdwdui, unidrv, unidrvui, unires, xpssvcs, xpsshhdr, prntvpt, filterpipelineprintproc,
  printfilterpipelinesvc). The module policy (ExVersion; the AppCompat entry `*`) named products by their major
  number alone, and 6 is also Internet Explorer 6's (6.0.2800) and MSXML 6's, whose modules must keep seeing
  Windows 2000. A product is now the leading numbers of a product version -- one, two or three of major, minor and
  build (`exc_imageversion.c`: ExcEntryProducts, ExcProductFromText, ExcProductsEqual, ExcFormatProduct,
  ExcProductListAdmits over the whole VS_FIXEDFILEINFO product version; ExCompat's per-program entries take the
  same form) -- and the installer runs `ExCompatCfg /preset xpsep`, which adds 6.0.5824 to the module entry:
  `* = 5.1.2600.3 product=14,49,6.0.5824`. The pack's modules see Windows XP SP3 with Windows XP's rules wherever
  they run -- the spooler (IsKMPD) and every program that prints to the printer (Windows 2000 loads a user-mode
  printer driver into the printing program) -- as Windows XP SP2 and later give them their own version; nothing on
  disk is changed. The pack's Unidrv -- which, as on Windows XP, has replaced unidrv.dll in W32X86\3 for every
  Unidrv-based printer -- then also takes its Windows XP path in DrvEnableSurface (GetVersionExW, 5.1 or later),
  as on XP; all of its imports resolve with ExWrapper.
* **Tests.** The .NET machine after the upgrade: the spooler reports the driver as user mode (DRIVER_INFO_5
  attributes 2), mxdwdrv.dll loads and answers DrvQueryDriverInfo(DRVQUERY_USERMODE) with 1; XPSPRINT.EXE
  (`test/xpsprinttest.c`) 8 of 8 -- CreateDC, StartDoc, a page of text, EndDoc, the document the spooler writes
  (29,966 bytes), a ZIP package with `[Content_Types].xml` and a FixedDocumentSequence -- and again after a spooler
  restart; NETXPS (`test/dotnet/NetXps.cs`) 5 of 5 on the 3.0 and on the 4.0 runtime: WPF's XpsDocument reads the
  printed document (one page), XpsDocumentWriter writes a visual to an XPS document that reads back with one page,
  System.Printing lists the printer's queue, and the pack's PrintTicket provider (prntvpt.dll) gives its
  PrintCapabilities (92 page sizes) and its default PrintTicket (NorthAmericaLetter, 816 x 1056). VERSIONT.EXE
  gains VERPRBXS.DLL (product 6.0.5824.16384, whose DllMain makes mxdwdrv.dll's VerifyVersionInfoW request: it
  loads and gets Windows XP SP3's answers) and VERPRBI6.DLL (6.0.2800.1106, Internet Explorer 6 SP1's: Windows
  2000's own answers, byte for byte); Windows XP SP3: 43 of 43. One thing the XP run showed: the request must be
  built with VerSetConditionMask, as the driver builds it -- Windows XP's sets the mask's top bit, and its
  RtlVerifyVersionInfo compares major, minor and service pack together only for a mask carrying it; the same three
  conditions shifted into place by hand answered FALSE on Windows XP SP3. `test/host/imageversion_hosttest.py`
  holds the product lists' parser, formatter and matcher (101 checks; IE 6's 6.0.2800 not admitted by 6.0.5824).

### B29. Windows Installer 4.5's EXE custom actions: Windows XP's SaferComputeTokenFromLevel and NtCompareTokens -- DONE (ExAdvapi, ExNtdll, 2026-12-22)
**Symptom:** after the .NET Framework 3.0 installed, its Workflow Foundation runtime failed on Windows 2000 ("The
requested Performance Counter is not a custom counter, it has to be initialized as ReadOnly"): the "Windows Workflow
Foundation" performance counter category was never registered. WF_3.0_x86.msi registers it with a deferred commit
EXE custom action (InstallPerfCounters, type 1634: `PerformanceCounterInstaller.exe install`), and its log said why it
had not run: "SaferComputeTokenFromLevel failed with last error = 1", then "Info 1721 ... A program required for this
install to complete could not be run" (type 1634 continues on failure, so the product still installed).
* **Windows Installer 4.5 starts every EXE custom action with a token from Safer.** msiexec runs as Windows XP SP3
  (ExCompatCfg's `msiexec.exe xpsp3`, Section 10 of the installer), so msi.dll (4.5, read with capstone) takes its
  Windows XP path: SaferCreateLevel(SAFER_SCOPEID_MACHINE, SAFER_LEVELID_FULLYTRUSTED, SAFER_LEVEL_OPEN),
  SaferComputeTokenFromLevel(level, token, &new, SAFER_TOKEN_MAKE_INERT), CreateProcessAsUser with the new token. It
  looks the function up by name; Windows 2000's advapi32 has none, so every EXE custom action -- immediate,
  deferred, impersonated or LocalSystem -- failed with 1721, in every package.
* **Windows XP's code (advapi32 5.1.2600.5512, read with its symbols)**, `modules/exadvapi/exadvapi_safertoken.c`:
  SaferComputeTokenFromLevel / ComputeAccessTokenFromCodeAuthzLevel (one function, two names, as in XP): no handle
  ERROR_INVALID_HANDLE; Safer off in Safe Mode (IsSaferDisabled: SafeBoot\Option's OptionValue, read once, the key
  opened with XP's access); the level by the handle's level id (a closed handle ERROR_INVALID_HANDLE); the DISALLOWED
  level ERROR_ACCESS_DISABLED_BY_POLICY; SAFER_TOKEN_COMPARE_ONLY (__CodeAuthzpCompareCodeAuthzLevelWithToken);
  otherwise __CodeAuthzpComputeAccessTokenFromCodeAuthzObject -- the thread's or the process's token when none is
  given, the system's and services' tokens unrestricted (IsSystemProcessOrService), the deny-only SIDs and the
  restricting SIDs from the token's groups and the level's lists (CodeAuthzpExpandWildcardList,
  CodeAuthzpInvertAndAddSids, CodeAuthzpSidInWildcardList, CodeAuthzpCompareWildcardSidWithSid: a domain group
  matched as S-1-5-21-*-RID, principal self standing for the user), CreateRestrictedToken with DISABLE_MAX_PRIVILEGE
  and, for an inert token, SANDBOX_INERT, SAFER_TOKEN_NULL_IF_EQUAL through NtCompareTokens, the primary token
  duplicated with its user as owner (again without, when the kernel refuses that owner), GENERIC_ALL for the user --
  and for a level below NORMALUSER for RESTRICTED -- added to its default DACL (CodeAuthzpModifyTokenPermissions),
  the level's owner set (CodeAuthzpModifyTokenOwner), the Safer flags given back with SAFER_TOKEN_WANT_FLAGS. The
  five levels' token definitions are the ones XP's engine writes into every level object it loads, whatever the
  policy says (SaferpEnforceDefaultLevelDefinitions): FULLYTRUSTED nothing; NORMALUSER all privileges but
  SeChangeNotifyPrivilege, Administrators, Power Users and the domain administrative groups deny-only, the user as
  owner; CONSTRAINED that and restricting SIDs (every group but those, plus RESTRICTED), flags 0x04000000;
  UNTRUSTED every group but Everyone, INTERACTIVE, Authenticated Users and Users deny-only, restricting SIDs
  RESTRICTED, Everyone, INTERACTIVE, Authenticated Users, Users, flags 0x03000000; DISALLOWED no token. Every SID is
  built from fixed numbers, the same on every language of Windows 2000.
* **Windows XP's NtCompareTokens** (a kernel service on XP, `ntoskrnl` 004B2718; `modules/exntdll/exntdll_comparetokens.c`,
  the augmented ntdll's NtCompareTokens / ZwCompareTokens): the same handle equal at once; users, restricting SIDs,
  groups (enabled, deny-only) and privileges (enabled) compared as XP's SepCompareSidAndAttributeArrays /
  SepComparePrivilegeAndAttributeArrays compare them, over Windows 2000's NtQueryInformationToken, with XP's statuses.
* **What Windows 2000's kernel does not have:** a token's inert mark (TokenSandBoxInert -- its NtQueryInformationToken
  answers STATUS_INVALID_INFO_CLASS) and SANDBOX_INERT among NtFilterToken's flags (ignored). The code treats a token
  as not inert, as XP's treats a failed query; an inert token asked for is the same token without a mark nothing on
  Windows 2000 reads. (GetTokenInformation's TokenSandBoxInert stays ExAdvapi's answer 1, exadvapi_token.c.) Three
  faults of XP's code are not copied: a token without a default DACL ends XP's program (here
  STATUS_UNSUCCESSFUL); XP closes the caller's token handle when no OutAccessToken is given; and leaves a duplicated
  token behind when its owner cannot be set.
* **Tests.** `test/safertokentest.c` (SAFERTOK.EXE), with the administrator's own token: both names one function;
  the argument checks (ERROR_INVALID_HANDLE, ERROR_ACCESS_DISABLED_BY_POLICY, ERROR_GEN_FAILURE); each level's
  token -- primary, the same user, the deny-only groups worked out from the running token's own groups,
  privileges, restricting SIDs, owner, the default DACL's added ACEs, the Safer flags; SAFER_TOKEN_NULL_IF_EQUAL,
  SAFER_TOKEN_MAKE_INERT, SAFER_TOKEN_COMPARE_ONLY (1 and -1); programs started with the inert FULLYTRUSTED token
  and with the NORMALUSER token (CreateProcessAsUser, cmd.exe's exit code); NtCompareTokens' answers and statuses.
  Windows XP SP3: 74 of 74; Windows 2000 with ExWrapper: 74 of 74 (the kernel mark, reported, is XP's 0 against
  Windows 2000's STATUS_INVALID_INFO_CLASS). MSIUI.EXE gains MSIUI3.MSI (`test/msiui/pkg3`): an immediate, a deferred
  and a deferred LocalSystem EXE custom action, each writing a marker file with the system's cmd.exe -- all three
  run on Windows XP SP3 and on Windows 2000 (19 of 19 on both; acceptance run #92, an upgraded Office 2010 machine:
  SAFERTOK 74 of 74, MSIUI 19 of 19, every other suite passing, the uninstall clean). On the .NET machine, Workflow Foundation reconfigured
  (`msiexec /i {7D1B85BD-AA07-48B8-808D-67A4067FC6BD} REINSTALL=ALL REINSTALLMODE=mus`): InstallPerfCounters ran
  ("Configuration completed successfully", no 1721), and NETWF on the 3.0 runtime passes 3 of 3 (the runtime
  started, a sequential workflow's total 42, a delay activity).

### B30. The service accounts' profiles as Windows XP's userenv makes and loads them -- DONE (ExAdvapi, 2026-12-22)
**Symptom:** WPF 3.0's setup logged "Error 2004. Method SHGetFolderPath failed. HRESULT: 0x80070003" in its
RemoveFontCacheData custom action, and the WPF font cache service (it runs as LocalService) had no font cache data
file. The custom action (AvalonCustomActions) logs the LocalService account on (LogonUserW, LOGON32_LOGON_SERVICE)
and asks `SHGetFolderPathW(NULL, CSIDL_LOCAL_APPDATA, token, 0)` for the account's Local AppData: there was none.
ExAdvapi gave Windows 2000 the two accounts and mounted their hives itself (the service accounts section below), but
measured against Windows XP SP3 their profiles were not the ones Windows XP makes:
* **the security:** the profile folder inherited "Documents and Settings"' ACL (LocalSystem and Administrators full,
  Users, Power Users and Everyone read) -- every user could read the account's profile and the account could not
  write in it; every key of the hive kept the Default User template's ACL, which lets the account only read its own
  HKEY_CURRENT_USER;
* **the folders:** only NTUSER.DAT, where Windows XP has the Default User profile's system folders (Cookies,
  History, Temporary Internet Files, ...);
* **the per-user classes hive:** none -- no HKEY_USERS\<SID>_Classes, no Software\Classes in the account's hive, and
  so no `<Local AppData>\Microsoft\Windows`, which is what makes the account's Local AppData exist.

**Windows XP's code (userenv 5.1.2600.5512, read with its symbols), `modules/exadvapi/exadvapi_svcprofile.c`.**
Windows XP's Service Control Manager loads the account's profile (LoadUserProfileW, a lite load) whenever it starts a
service as LocalService or NetworkService; userenv makes the profile the first time and loads it each time
(CUserProfile::LoadUserProfileP). Its steps, ported:
* **CreateLocalProfileImage -> CreateSecureDirectory:** the folder is created with a DACL of its own -- the account,
  LocalSystem and Administrators FILE_ALL_ACCESS on the folder, and the same three GENERIC_ALL inherited by
  everything below it (OBJECT_INHERIT | CONTAINER_INHERIT | INHERIT_ONLY); none of the profiles directory's ACEs.
* **IssueDefaultProfile -> CopyProfileDirectoryEx(Default User, profile, CPD_SYSTEMDIRSONLY | ...):** for a lite load
  only the Default User folders carrying FILE_ATTRIBUTE_SYSTEM are copied, with everything below them
  (RecurseDirectory: a folder that is not one is searched for system folders, its files left; encrypted folders and
  reparse points skipped); the hive is Default User's NTUSER.DAT copied.
* **SetupNewHive:** SetDefaultUserHiveSecurity -- the account, LocalSystem and Administrators KEY_ALL_ACCESS,
  RESTRICTED KEY_READ, and the four inheritable ones (GENERIC_ALL, RESTRICTED GENERIC_READ) -- set on every key of a
  new hive (ApplySecurityToRegistryTree), then SecureUserKey on `Software\Microsoft\Windows\CurrentVersion\Policies`
  and `Software\Policies`: the same with the account limited to KEY_READ / GENERIC_READ.
* **LoadUserClasses, with every load:** CreateClassesFolder (the account's CSIDL_LOCAL_APPDATA +
  `\Microsoft\Windows`), MoveUserClassesBeforeMerge (an NT 4 upgrade's Software\Classes\Clsid moved to
  Explorer\Clsid), CreateClassHive (UsrClass.dat loaded at HKEY_USERS\<SID>_Classes; a new one gets the default hive
  security and the hidden attribute), MapUserClassesIntoUserHive (Software\Classes made a volatile registry link,
  REG_LINK `SymbolicLinkValue`, to `\Registry\User\<SID>_Classes`).

**On Windows 2000** the same steps run where ExAdvapi mounts the hives (`ExMountServiceAccountHives`, at every boot
by the ExSvcHost service, and by ExSvcAcctd when it is run): ExSvcProfileMakeImage before the hive is loaded,
ExSvcProfileSetupHive and ExSvcProfileLoadClasses after. Every path comes from the running system -- the profiles
directory and Default User from ProfileList, the account's Local AppData from its own hive's User Shell Folders --
so every language edition gets its own folder names; a folder the classes folder needs takes the attributes of the
Default User folder of the same name, as the shell's folders have them on Windows XP. A profile an earlier
ExWrapper made is brought to the same state once, on the first boot after the upgrade: the folder's DACL set and
inherited by what is in it, the system folders copied, the hive's root given the hive DACL with the inherited ACEs
of the keys below recomputed (keys a program gave an ACL of its own, Office's among them, keep it), and a
Software\Classes key of its own, if it holds anything, carried into the new classes hive (saved and restored onto its
root) before the link takes its place -- no per-user class registration is lost. Windows XP's PatchLocalAppData
(an NT 4 profile's missing Local AppData value) is not needed: a hive made from Default User has the value.

**Measured (2026-12-22).** Windows XP SP3: the six folder ACEs, NTUSER.DAT the account's, LocalSystem's and the
Administrators' alone, HKEY_USERS\S-1-5-19 / S-1-5-20 and every key below them the eight hive ACEs, the two policy
keys the account's KEY_READ, S-1-5-19_Classes and S-1-5-20_Classes loaded, Software\Classes a REG_LINK to them.
Windows 2000 with ExWrapper, installed fresh: the same, ACE for ACE (the hive roots' control word too, 0x8004), and
the same folders (Application Data\Microsoft\Internet Explorer, Cookies, Local Settings\History, Temporary Internet
Files\Content.IE5, Local Settings\Application Data\Microsoft\Windows\UsrClass.dat, hidden); an upgraded machine the
same ACEs (the roots marked protected, 0x9404, as SetSecurityInfo marks a DACL it propagates). On the .NET machine
(upgraded), WPF 3.0 reconfigured (`msiexec /i {BAF78226-3200-4DB4-BE33-4D922A799840} REINSTALL=ALL
REINSTALLMODE=mus`, 0): "Got the LOCAL_APPDATA folder for LocalService account", "FontCache data file is successfully
generated" (FontCache3.0.0.0.dat in the account's Local Settings\Application Data), no Error 2004; NETTEST after it:
every console, Windows Forms, WPF, XPS, WCF and WF check passing on the 2.0, 3.0 and 4.0 runtimes.
* **Test:** `test/svcprofiletest.c` (SVCPROFT.EXE, in the acceptance run): as the administrator, each account's
  ProfileImagePath, the folder's and NTUSER.DAT's DACLs, the hive's, the two policy keys' and the classes hive's
  DACLs ACE for ACE, the Software\Classes link and UsrClass.dat; then, from a service of each account (CreateService
  with "NT AUTHORITY\LocalService" / "NT AUTHORITY\NetworkService", no password, as a setup registers one), the
  process's user, SHGetFolderPath(CSIDL_LOCAL_APPDATA) with the account's token (what WPF asks) and without one, a
  file made and removed in its Local AppData, a key and a value in its HKEY_CURRENT_USER, a class key made under
  HKEY_CURRENT_USER\Software\Classes found in HKEY_USERS\<SID>_Classes. Windows XP SP3: 32 of 32; Windows 2000 with
  ExWrapper (the upgraded .NET machine): 32 of 32, every line as Windows XP's. Acceptance runs #93 and #97 (upgraded
  Office 2010 machines: their NetworkService profile, the licensing service's, brought to Windows XP's state; #97, the
  final build, with SVCPROFT in the suite: 32 of 32): every suite passing, Office's licensing status as before; both
  uninstalls clean. NETTEST on the final build: every check passing on the 2.0, 3.0 and 4.0 runtimes. The carry of an earlier Software\Classes key,
  checked with a lab probe on the .NET machine (NetworkService's classes hive unloaded and its file moved away,
  the link replaced by a key of its own holding a key and a value, then ExMountServiceAccountHives): the key, its
  subkey and the value found in the new classes hive with the hive's eight ACEs, Software\Classes the link again
  and the carried key seen through it, the new UsrClass.dat hidden -- 12 of 12, SVCPROFT 32 of 32 after it. (Its
  first form restored with a second handle to the new hive's root open, and the registry refused the restore with
  ERROR_ACCESS_DENIED; the carry now comes before the root is opened for its security.)

### B31. The service pack as the registry records it, for presented programs -- DONE (ExCompat, 2026-12-23)
**Symptom:** .NET Framework 3.5 SP1's setup failed with 1603: its XPS Essentials Pack package
(`XPSEPSC-x86-en-US.exe`, KB954550-v5, update.exe 6.3.13.0) refused the machine -- update.exe's CheckSystem
compares the service pack against its `update.inf` (MinNtServicePackVersion=256, MaxNtServicePackVersion=768:
Windows XP SP1 to SP3) and stopped with 0xF06B ("the service pack on this machine is newer than the update").
update.exe does not ask GetVersionEx for it (that answer ExCompat already presents as Windows XP SP3): it reads
`HKLM\System\CurrentControlSet\Control\Windows` value `CSDVersion` (REG_DWORD, `(major << 8) | minor` --
0x400 on Windows 2000 SP4), with RegOpenKeyExA / RegQueryValueExA (update.exe 0x10721AD).

**How** (`modules/excompat/exc_registryversion.c`). In a program ExCompat presents as another Windows version, the
registry's record of the service pack says what the presented version says: ntdll's NtQueryValueKey and
NtEnumerateValueKey are redirected in that process (a five-byte jump on each service stub, the stub's own
`mov eax, <service number>` kept in a trampoline) to code that runs Windows 2000's service and then, when the key is
the current control set's `Control\Windows` (compared by its full name, NtQueryObject's ObjectNameInformation, with
the name captured at start -- `CurrentControlSet` resolved to `ControlSetNNN` by the kernel, whatever the language
of the system), the value `CSDVersion` (case ignored), a REG_DWORD of 4 bytes, and the class one that carries data
(KeyValueFullInformation, KeyValuePartialInformation, KeyValuePartialInformationAlign64; enumeration's
KeyValuePartialInformation names the value through a Basic query), replaces the data with the presented
`PEB.OSCSDVersion`. Every other key, value, class and program is answered by Windows 2000 unchanged; the registry
itself is not written.

**Validation.** KRNLVER.EXE (`test/kernelversiontest.c`) reads the record six ways (RegOpenKeyExA ANSI and wide,
another case of the key name, RegEnumValueW, the explicit `ControlSetNNN` from `SYSTEM\Select\Current`): plain,
Windows 2000's 0x400; presented as Windows XP SP3, 0x300 -- 18 of 18 both ways. `XPSEPSC-x86-en-US.exe /quiet`
then exits 3010 (installed, restart needed), and the whole .NET Framework 3.5 SP1 setup exits 0 (see the .NET
section below).

### B32. Kaspersky Anti-Virus 2019's user-mode needs from Windows XP -- DONE (ExKernel, ExCrypt, ExRpcrt4, ExSetup, ExNtdll, 2026-12-23)
**Symptom:** the programs, plug-ins and setup libraries of Kaspersky Anti-Virus 19.0.0.1088 (its kernel side is A21 / A22)
import functions Windows 2000 does not have -- and a module that imports a name its DLL lacks does not load at all:
ntdll's **NtCreateKeyedEvent** (and the other keyed-event services), psapi's **EnumPageFilesA** (the plug-in bl.ppl),
rpcrt4's **RpcServerInqCallAttributesA** (prremote.dll, the setup's custom-action library, ztuu_utility.exe),
setupapi's **SetupUninstallOEMInfW** and **SetupVerifyInfFileW** (drvinst.dll, the MSI's driver-installation custom
action) and crypt32's **CryptSIPRetrieveSubjectGuidForCatalogFile** (crpthlpr.ppl; Windows XP exports it at ordinal
1206). Found by reading every import table of the extracted product; msi's ordinal 281 (MsiSetExternalUIRecord) is
in ExWrapper's Windows Installer 4.5, and the remaining names are Windows Vista's, which the product looks up at run
time only.

**How:** each is Windows XP SP3's code, read with REA's Ghidra and Windows XP's symbols, and each family completed
(the A and W forms, the Zw aliases):
* **ntdll's keyed events:** ExNtdll had them (the rendezvous on Windows 2000's primitives); the augmented ntdll now
  forwards NtCreateKeyedEvent and NtOpenKeyedEvent and the Zw aliases of all four services.
* **psapi's EnumPageFilesW / A** (`exkernel_psapi.c`, psapi 76BF3FE1 / 76BF4150): SystemPageFileInformation
  (class 18) in a buffer that grows as XP's grows, an ENUM_PAGE_FILE_INFORMATION per page file and the name from
  its drive letter on (the kernel names it `\??\C:\pagefile.sys`), the callback's answer not looked at -- XP's
  walk, bounds included; the A form converts each name (the system's ANSI code page, sized for a double-byte code
  page, where XP sizes one byte per character).
* **crypt32's CryptSIPRetrieveSubjectGuidForCatalogFile** (`excrypt_sip.c`, crypt32 77AEE94F): the subject package a
  catalog member is hashed with -- the PE package for a PE image, the cabinet package for "MSCF", the flat package
  for anything else (and for a file of fewer than 4 bytes) --, by name or by handle, XP's errors.
* **rpcrt4's RpcServerInqCallAttributesA** (`exrpcrt4.c`, rpcrt4 77EBBFA1): XP's wrapper of the W form -- Unicode
  buffers for the principal names asked for, the lengths given back, the names converted --; the W form now answers
  RPC_S_NO_CALL_ACTIVE and RPC_S_INVALID_BINDING as XP's does.
* **setupapi's SetupUninstallOEMInfW / A** (`exsetup_oeminf.c`, setupapi 7794BD59): XP's checks (flags,
  Reserved, a path), the INF found in the INF folder, kept while a device uses it (pAnyDeviceUsingInf: SetupDi's
  device list, each device's driver key) unless SUOI_FORCEDELETE, its catalog removed from the catalog database
  (pSetupUninstallCatalog: CryptCATAdminRemoveCatalog), the .inf and its .pnf deleted.
* **setupapi's SetupVerifyInfFileW / A** (`exsetup_oeminf.c`, setupapi 7798579F / 77986D81): the INF found along
  the INF search path or made a full path, loaded, its original name and catalog read
  (SetupQueryInfOriginalFileInformationW), then Windows XP's VerifyDeviceInfFile and its **_VerifyFile** (779734E4)
  ported over wintrust's catalog database: the INF's hash, each catalog holding it (for an INF of the INF folder:
  the catalog installed with it, or -- one of Windows's own INFs -- every catalog but the ones copied in with OEM
  INFs), the driver-signing policy (WinVerifyTrust, DRIVER_ACTION_VERIFY) giving the signer's name and version;
  for an INF elsewhere, its catalog beside it, whose own signature is verified first. Windows 2000's own VerifyFile
  is not used: it ends, when no catalog verifies the file, with the file's own embedded signature -- for an INF,
  TRUST_E_SUBJECT_FORM_UNKNOWN -- where Windows XP's call passes VERIFY_FILE_IGNORE_SELFSIGNED and answers the
  catalog database's error, ERROR_NOT_FOUND. Exceptions in the frame answer as XP's (ERROR_INVALID_DATA in the W
  form). The **A form is Windows XP SP3's as it is**: it keeps the W form's BOOL in its error variable, so an INF the
  W form verifies answers FALSE with last error 1 (the caller's block untouched), a wrong cbSize TRUE with last
  error 0 -- measured on Windows XP SP3, and kept, so that a program meets on Windows 2000 what it met on Windows XP.

**Validation.** KAVUTEST (`test/kavusertest.c`): the page files by both forms (the callback's FALSE not ending the
walk), the three subject packages and the errors, the RPC attributes outside a call, SetupVerifyInfFile's checks,
machine.inf verified with its catalog and signer, the A form's answers, an unreadable block, a missing INF, an OEM
INF no catalog holds (FALSE, ERROR_NOT_FOUND, no catalog), SetupUninstallOEMInf's checks and a test INF copied in
with SetupCopyOEMInfW and removed (.inf and .pnf gone), a keyed event made and released with no waiter. Windows XP
SP3: 42 of 42 (the A form's answers measured there first); Windows 2000 with ExWrapper (the package installed over
the acceptance image): 42 of 42, every value as Windows XP's -- the OEM INF no catalog holds ERROR_NOT_FOUND on both
(Windows 2000's own VerifyFile had answered TRUST_E_SUBJECT_FORM_UNKNOWN), machine.inf's signer the catalog's own
("Microsoft Windows 2000 Publisher", version 2:5.0, where Windows XP's catalog names its own).

### B33. A service registered as "NT AUTHORITY\LocalService" or "NT AUTHORITY\NetworkService" starts at its first StartService -- DONE (ExAdvapi, 2026-12-23)
**Symptom:** acceptance run #99 (the build that made ExNtos.sys a boot driver): SVCPROFT's LocalService service
failed with ERROR_SERVICE_DEPENDENCY_FAIL (1068) at every one of its twenty starts over ten seconds, while the
NetworkService service, made the same way a moment later, started; runs #96 to #98 had passed.

**Cause (services.exe 5.0.2195.6700, read with its symbols -- the PDB mapped through the .DBG's OMAP; Update
Rollup 1's 7035 takes the same path).** Windows 2000's service controller decides about Net Logon at the first
start, and for good. RStartServiceW -> ScStartServiceAndDependencies -> ScSetServiceStartRequest marks the service
and its start dependencies and then calls **ScCheckNetLogonDepend**, which reads ObjectName from the registry and,
for any account other than "LocalSystem" not written in the ".\" form, sets NetLogon's start request and links a
DEPEND_RECORD of type 0x80 (a service dependency) on the NetLogon record into the service's start-dependency list
in memory. ScDependenciesStarted finds NetLogon stopped: 1068. The record stays -- a later start, with the
ObjectName rewritten meanwhile, walks the same list and fails the same way until the service controller restarts
(only ScDeleteStartDependencies, when the dependencies are reconfigured, removes it). ExWrapper wrote the ".\" form
from a watcher of the service database (ExSvcHost, the service-accounts section below), and that is a race: a
program that creates a service and starts it at once can reach StartService before the watcher's pass reaches the
new key -- the test's first StartService did, in a build whose boot took a different course.

**Fix (`modules/exadvapi/exadvapi_svcacct.c`).** advapi32's own **CreateServiceW / A, ChangeServiceConfigW / A and
StartServiceW / A** are repointed at ExAdvapi (ADVAPI32_SERVICE_REDIRECTS entries 3..8 in
`tools/augment_sysrepl_office.py`, the originals at advapi32's ordinal-only aliases 1163..1168), which write the
".\" form before the service controller can start the service: CreateService for the service it made, before it
returns the handle; ChangeServiceConfig (it knows its service only by its handle) and StartService (for services
registered by any other means -- a .reg import, a setup that writes the key itself) with one pass over the service
database before the call. Calls about every other account go to the originals untouched, and the caller's last
error is the original's. The watcher stays for the starts that never come through advapi32 (an automatic start at
the next boot), and is now race-free itself: its notification is armed before each pass and waited for after it, so
a change made during a pass is seen.

**Validation.** SVCPROFT's new check **svc-start-first**: the first StartService, called right after CreateService,
starts the service. Windows XP SP3: 34 of 34; Windows 2000 with ExWrapper (the package installed over the
acceptance image of run #99): 34 of 34, both services started by their first StartService.

### B34. Windows XP's SetupInstallFromInfSection flags: SPINST_COPYINF and Windows XP's SPINST_ALL -- DONE (ExSetup, 2026-12-23); the callback-aware DLL registration OPEN
**Symptom:** with A23 in place Kaspersky Anti-Virus 2019's installation went on until its driver installer
(drvins32.dll, the MSI's DriverAction) came to the file system filter: "reg_inf(...klif.inf) failed.
SetupInstallFromInfSection() failed with error 0x3ec" (ERROR_INVALID_FLAGS), the MSI's InstallExecute failed and the
product rolled back (1603). drvins32 calls `SetupInstallFromInfSectionW(NULL, inf, section, 0x3FF,
HKEY_CLASSES_ROOT, path, SP_COPY_NEWER, callback, ...)` -- 0x3FF is SPINST_ALL as Windows XP's headers define it.

**Cause (setupapi 5.1.2600.5512 and 5.0.2195.6622, read with REA's Ghidra).** Windows XP added SPINST_COPYINF (0x200)
and SPINST_REGISTERCALLBACKAWARE (0x80000), and its SPINST_ALL includes the first. Windows XP's
_SetupInstallFromInfSection (7797F709) refuses only bits outside 0x3FF and the four modifier flags (mask 0xFFF0FC00),
SPINST_SINGLESECTION with anything but SPINST_LOGCONFIG, and both log-configuration modes together; Windows 2000's
(778C2B98) refuses every bit outside 0x1FF and the three modifiers it has, before doing anything. Both then work
through the same operations in the same order -- log configurations, INI files, registry and bit-registry entries,
INI-to-registry, DLL registration and unregistration, profile items, the files last -- Windows XP with one step more
before the files: the section's **CopyINF** directives (pSetupCopyRelatedInfs 77951221): for an INF outside the
folders of the INF search path (pSetupInfIsFromOemLocation), each field of each CopyINF line names an INF next to it
-- the field in place of the INF's file name, made a full path -- copied in with SetupCopyOEMInfW(path, NULL,
SPOST_PATH, 0, ...); a copy that fails is only logged, and the step answers NO_ERROR (ERROR_INVALID_PARAMETER without
an INF or a section, ERROR_INVALID_HANDLE for an INF it cannot lock).

**Fix (`modules/exsetup/exsetup_infsection.c`).** setupapi's SetupInstallFromInfSectionW / A are repointed at ExSetup
(SETUPAPI_REDIRECTS in `tools/augment_sysrepl_office.py`, the originals at setupapi's ordinal-only aliases 1101 and
1102; ExSetup reaches an original through one resolver now, `ExSetupOriginalRoutine` in `exsetup.c`, which
pSetupSetGlobalFlags uses as well). Flags Windows 2000 accepts go to the original as they are, and so do flags
Windows XP refuses (Windows 2000 refuses them too, with the same error, logging the section as Windows XP does). With
SPINST_COPYINF the section is installed in Windows XP's order: the original for every operation before the files,
Windows XP's CopyINF step, the original for the files -- the calls Windows 2000's routine makes, two of them instead
of one. The CopyINF step is Windows XP's over Windows 2000's public INF functions and its own InfIsFromOemLocation
(the routine Windows XP renamed pSetupInfIsFromOemLocation; the same test of the INF search path); the A form
converts the section name as Windows XP does (CaptureAndConvertAnsiArg, the system's ANSI code page). Not
reproduced: the setupapi.log lines of the CopyINF step (Windows XP's logging is internal to setupapi).
SPINST_REGISTERCALLBACKAWARE alone changes nothing in Windows XP either and is taken out.

**OPEN:** SPINST_REGISTERCALLBACKAWARE together with SPINST_REGSVR / SPINST_UNREGSVR asks for Windows XP's
callback-aware DLL registration (pSetupProcessRegSvrSection: the caller's callback told of each RegisterDlls entry
before and after -- SPFILENOTIFY_STARTREGISTRATION / ENDREGISTRATION -- and its answer obeyed, with Windows XP's
registration process and its time-outs). It is not ported; such a call gets Windows 2000's answer,
ERROR_INVALID_FLAGS. No program met so far passes it.

**Validation.** KAVUTEST's new checks (test/kavusertest.c): an INF in the temporary folder whose DefaultInstall
section adds a registry value and names a second INF in a CopyINF directive, installed with 0x3FF -- TRUE, the value
written, the second INF copied into the INF folder (SetupCopyOEMInfW with SP_COPY_NOOVERWRITE then answers
ERROR_FILE_EXISTS with its oem<N>.inf, removed again) --, the A form the same, ERROR_INVALID_FLAGS for 0x400 and
for SPINST_SINGLESECTION with the registry, SPINST_REGISTERCALLBACKAWARE with the registry alone accepted; (INFO)
with SPINST_REGSVR.

### B35. Windows XP's 32-bpp alpha icons and cursors: CreateIconIndirect -- DONE (ExUser, 2026-12-24)
**Symptom:** Adobe Photoshop CS4 ran, but every tool cursor over the canvas was a black square with the tool's
outline in white.

**Cause (user32 / win32k 5.1.2600.5512 read with their symbols; the cursors captured with gdb on
user32!CreateIconIndirect).** Photoshop builds its cursors with CreateIconIndirect(fIcon = FALSE): an AND mask that
is all zero and a 32-bpp colour DIB with straight alpha -- the brush cursor an opaque black ring (0xFF000000), a
soft white halo at alpha 0x0F..0x5F, transparent (0x00000000) around. Windows XP's CreateIconIndirect copies a colour
bitmap of one plane and 32 bits per pixel as it is (CopyBmp, flag 0x800), and win32k's ProcessAlphaBitmap keeps a
premultiplied copy when any pixel's alpha byte is not zero: DrawIconEx blends through it and the pointer is an alpha
sprite (SPS_ALPHA, bSpUpdateAlpha); the caller's mask serves only DI_MASK. Windows 2000 copies the colour to the
screen's format, losing the alpha, and draws (screen AND mask) XOR colour: an empty mask paints every transparent
pixel black.

**Fix (`modules/exuser/exuser_alphaicon.c`).** user32's CreateIconIndirect is repointed at ExUser (USER32_REDIRECTS,
the original at alias 1125). A colour bitmap of one plane and 32 bits per pixel is read as a 32-bpp DIB, as
ProcessAlphaBitmap reads it; with any non-zero alpha byte the icon is made, by Windows 2000's routine, from the mask
the alpha channel implies (alpha 0x80 and above: the pixel's colour and mask 0; below: colour 0, mask 1) and a
32-bpp DIB section of the colours -- Windows 2000's pointer and DrawIconEx cannot blend per pixel, so soft edges are
hard and Photoshop's faint halo is left out. (A 32-bpp bitmap made with CreateBitmap lost its colours in Windows
2000's routine -- opaque white came out black --; a DIB section carries its format.) An icon without an AND mask is
refused by Windows XP (its routine reads the mask's size first) and is left to Windows 2000's routine to refuse, not
given the computed mask. Everything else, and every failure, goes to Windows 2000's routine unchanged. GetIconInfo
returns the bitmaps the icon was made with.

**Validation.** `test/alphaicontest.c` (ALPHAICO.EXE, in the acceptance run): the exports; a cursor and an icon from
an alpha bitmap with an empty mask drawn over a background -- alpha 0 leaves it, 0xFF shows the colour (the same on
Windows XP SP3), 0x40 and 0x7F leave it and 0x80 shows the colour, GetIconInfo's mask 1 exactly where alpha is below
0x80 (Windows 2000 + ExWrapper); the same alpha bitmap with no mask refused (the same on Windows XP SP3); plain
32-bpp, 24-bpp and monochrome icons through their own masks: 8 of 8 on Windows XP SP3, 11 of 11 on Windows 2000 +
ExWrapper; Photoshop's brush cursor is its outline.

### B36. Windows XP's SFGAO_STREAM: a folder of the file system is not a stream -- DONE (ExShell, 2026-12-24)
**Symptom:** Adobe Bridge CS4 (with its XP SP3 entry) stopped at startup, an access violation in Bridge.exe
(0x7EDF18) on a NULL object, before its window appeared.

**Cause (traced with gdb in the guest; Bridge.exe read with REA's Ghidra).** The browser window's document had no
location (the navigation was asked to go to an empty node), because Bridge's cache -- an embedded MySQL server,
libmysqld -- never started: Adobe's ZFile library looked for `<application folder>\db_support\install` in
`C:\Program Files\Adobe\db_support` ("Cannot find installation folder for MySQL"). ZFile appends a child name to a
folder only when the item is a "real folder", which it asks the parent folder's IShellFolder::GetAttributesOf for:
SFGAO_FOLDER set and SFGAO_STREAM (0x00400000) not. Measured with the desktop's ParseDisplayName and the parent's
GetAttributesOf: Windows 2000 answers C:\WINNT 0x70400177, C:\ 0x20400000, a file 0x40400177 -- the bit is Windows
2000's SFGAO_CANMONIKER, set on every file-system item --; Windows XP answers C:\WINDOWS 0x7080017F, C:\ 0x20000000,
a file 0x40400177 -- the bit is SFGAO_STREAM, on files only. Every folder of Windows 2000 was a file to ZFile, and
the child became a sibling.

**Fix (`modules/exshell/exshell_attributes.c`, `exshell_native.c`).** shell32's SHGetDesktopFolder and
SHBindToParent are repointed at ExShell (SHELL32_REDIRECTS, the originals at aliases 1100 / 1101). Before the first
folder is handed out, the GetAttributesOf method of the folder classes a file-system item is asked through -- the
desktop, My Computer (the drive roots), a file-system folder (the Windows directory's), My Documents (mydocs.dll) --
reached through the shell's own interfaces, is pointed, in this process's memory, at a routine that calls Windows
2000's method and clears 0x00400000 from an answer that has SFGAO_FOLDER: Windows XP's answer. A caller in a module
of the Windows directory (GetSystemWindowsDirectoryW) -- Windows 2000's own components, which may use CANMONIKER --
gets Windows 2000's answer; ExShell's own Shell Item gets Windows XP's. Windows XP's SFGAO_STORAGE and
SFGAO_STORAGEANCESTOR on folders promise IStorage access Windows 2000 does not give and are not added.

**OPEN:** attributes a program reads through one of Windows 2000's own shell routines -- SHGetFileInfo with
SHGFI_ATTRIBUTES, for one -- are asked for by shell32, a Windows component, and keep Windows 2000's answer. No
program met so far tests the bit that way.

**Validation.** `test/shellattrtest.c` (SHATTR.EXE, in the acceptance run): the exports; the Windows directory, the
drive root, the system directory through its parent's own folder object and My Computer through the desktop answer
FOLDER without STREAM, the program's own file STREAM without FOLDER: 5 of 5 on Windows XP SP3, 6 of 6 on Windows
2000 + ExWrapper; Bridge CS4 opens, browses My Documents with thumbnails, previews and metadata.

### B37. Adobe Creative Suite 4 -- the rest, item by item (2026-12-24)
* **ExtendScript Toolkit CS4 -- DONE (A30, B38).** It stopped at startup with an access violation in its
  WM_CTLCOLOR handler (ESTK 0x47519A): Windows 2000's comctl32 5.81 tree view asks its parent for the edit
  control's brush while it takes its font, before ScriptUI's widget exists; the Toolkit's manifest asks for Common
  Controls 6.0, whose tree view asks only when it paints. With A30 the Toolkit gets comctl32 6.0 from WinSxS and,
  with B38, 6.0's own buttons and edit controls: it starts, its data browser lists app, bridge, photoshop and the
  other objects, scripts run ("Execution finished. Result: 42").
* **The Adobe AIR applications (Acrobat.com, Adobe Media Player) -- the same on Windows XP SP3 today; nothing for
  ExWrapper to do.** The installer's status 7 for them is kORSuccessWithMessage (the payload's own success text,
  "You just installed Acrobat.com"), yet neither application was there. Their installer, Adobe AIR 1.1's
  application installer, writes its log when `.airappinstall.log` exists in the user's profile: "failed while
  unpackaging: ... invalid package signature, errorID=5022", and its window says "the AIR file is damaged" --
  word for word the same on Windows XP SP3 (the AIR 1.1 runtime installed there from the same payload, a throwaway
  copy of the reference VM). The packages are signed with Adobe's 2007 code-signing certificate (VeriSign, valid
  until 2008-12-10) and timestamped on 2008-08-06 by GeoTrust Timestamping Signer 1 (valid until 2017-10-30) under
  the Thawte Timestamping CA (valid until 2020-12-31); AIR 1.1 judges the timestamp's chain at today's date, so
  since 2021 no system accepts them. With the guest clock at 2010-06-15 (QEMU's -rtc base, a throwaway overlay of
  the lab VM) Windows 2000 + ExWrapper shows "Publisher Identity: VERIFIED", installs both applications and runs
  them (Acrobat.com: "Error contacting server" -- the service is gone; Adobe Media Player: Offline). Accepting an
  invalid signature would be a fake; it stays as Windows XP has it.
* **Adobe Drive's file system driver (ADFS.SYS) -- DONE (A29).** Its service runs (state 4). ADConnect.exe, in the
  Drive's folder, is a helper of the Drive's other parts (connect, disconnect, add and remove a disc on
  \\.\ADVirtualDiskDevice, by command line): started alone it ends with 1 after 19 DLL loads and no exception
  (LTRACE), as designed.
* **Device Central CS4's Bluetooth task -- DONE.** Its `Required\Tasks\Bluetooth\Bluetooth.dll` imports Windows
  XP's Bluetooth API from bthprops.cpl, which the installer now copies from the user's own Windows XP SP3 media
  (`tools/xp_system_payload.py`, like credui.dll): Project > New Task > Send to Bluetooth Device..., Search loads
  Bluetooth.dll and bthprops.cpl into Device Central and answers "Bluetooth is not available." -- Windows XP's
  answer on a machine without a Bluetooth radio (BluetoothFindFirstRadio: ERROR_NO_MORE_ITEMS).
* **Photoshop's 11.0.1 update -- DONE.** The Adobe Update Installer, started through ExSpoof, installs it ("Adobe
  Photoshop CS4 11.0.1 - Installed successfully"); Photoshop's System Info reports 11.0.1 (11.0.1x20090218), and
  it opens, paints and closes as before.
* **The installers' early exit with STATUS_INVALID_PARAMETER (0xC000000D) -- EXPLAINED: Windows XP's own
  behaviour, the same on Windows XP SP3 (2026-12-24); REPAIRED beyond XP: ExKernel's AttachConsole gives a dead
  standard handle the console's own (2026-12-25, B14).** Seen twice: once with the
  CS4 installer (B35's runs) and once with the 11.0.1 update installer; the update installer's log (PDApp's
  pbs.log) stopped right after "Called CAdobeUpdateInstallerApp::InitInstance", with no Dr. Watson record.
  - *What the installers do.* Both Setup.exe programs -- the CS4 bootstrapper and the Adobe Update Installer, built
    with Visual C++ 2005 and its C runtime linked in -- begin InitInstance with the usual idiom of a GUI program
    that can report to a command prompt: `AttachConsole(ATTACH_PARENT_PROCESS)` (looked up with GetProcAddress),
    and when it succeeds `_wfdopen(_open_osfhandle(GetStdHandle(STD_OUTPUT_HANDLE), _O_TEXT), L"w")` copied over
    stdout (update installer 0x4016A2..0x4016FA, bootstrapper 0x42AEC9..0x42AF17). The descriptor is not checked:
    when GetFileType of the standard output handle fails, `_open_osfhandle` answers -1 and the C runtime's
    parameter check in `_wfdopen(-1)` ends the process -- `_invoke_watson` (update installer 0x494B69): a fake
    exception record with code 0xC000000D to UnhandledExceptionFilter, then `TerminateProcess(GetCurrentProcess(),
    0xC000000D)`. No exception is raised, so a debugger such as Dr. Watson sees none.
  - *Why the handle is dead.* AttachConsole gives the attaching process the console's first three handles, 3, 7
    and 11, as its standard handles -- Windows XP's SrvAttachConsole (winsrv 5.1.2600.5512 @ 0x75B7D3CB) copies
    the parent's console data and inheritable handles slot for slot (ConsoleAddProcessRoutine) and writes 3, 7
    and 0xB into the CONSOLE_INFO unconditionally; ExConsrv does the same (B14). cmd.exe -- Windows 2000's 5.0 and
    Windows XP's 5.1 alike -- leaves its handle 7 closed after a command run with `> file 2>&1`: standard output
    comes back as handle 11 and standard error as 15, and the next such command gives 7 back. A GUI program
    started from that command prompt -- directly, or through ExSpoof, a console program that inherits the same
    handles -- is told that its standard output is 7, which it does not have. Lab session 22 ran `dir ... >
    startmenu.txt 2>&1` right before the update installer; the restart before it was a coincidence.
  - *Reproduced at will, both systems.* A probe (a console program reporting GetFileType of handles 3..23, and the
    same program linked as a GUI program reporting what AttachConsole gives it) after the same sequence of
    commands -- a plain redirection, `> file 2>&1`, a pipe, `> nul`, `> nul 2>&1` -- gives the same layouts and the
    same attach answers on Windows 2000 + ExWrapper and on Windows XP SP3, step for step (after `> file 2>&1`:
    standard handles 3, 0xB, 0xF, handle 7 invalid; the attached child: 3, 7, 0xB with GetFileType(7) =
    FILE_TYPE_UNKNOWN). The update installer through ExSpoof right after one `> file 2>&1` (session 38b) ends with
    -1073741811; gdb at NtTerminateProcess(0xC000000D) shows the call from `_invoke_watson` (Setup.exe 0x494C4F)
    reached from `_wfdopen` (0x4941EB). The same installer on Windows XP SP3, started from a command prompt
    after one `> file 2>&1`: "Adobe Setup has encountered a problem and needs to close", exit -1073741811; after a
    second one (handle 7 back): "Begin Adobe Update / UI mode: Full GUI" in the console and its Welcome page --
    exactly as on Windows 2000 (four further restart cycles under gdb, the installer started right after logon
    without that redirection: all normal).
  - *Repaired, where ExWrapper goes beyond Windows XP.* A standard handle that names nothing is of no use to any
    program, so ExKernel's AttachConsole now gives each one Windows XP's answer leaves dead the console's own
    (CONIN$ / CONOUT$, in the slot XP named; B14, "Standard handles that work"); handles XP's answer serves stay
    as XP gives them. Lab session 41a, the Photoshop lab machine upgraded with the current installer: in a fresh
    command prompt, one `dir ... > file 2>&1` (the probe: standard handles 3, 0xB, 0xF, handle 7 invalid -- the
    layout of session 38b), then the 11.0.1 update installer through ExSpoof: "Begin Adobe Update / UI mode: Full
    GUI" in the console and its Welcome page ("Adobe Photoshop CS4 11.0.1 - Already Installed"), Quit, exit 29 --
    where session 38b ended with -1073741811. Windows XP SP3 itself still ends the installer there. ATTACHC's
    freed-slot phase (B14) runs in every acceptance run (#114: 7 of 7).
* **The installer.** Its own pages refuse Windows 2000 (Windows XP SP3 / Vista SP1): it runs through ExSpoof, which
  now gives its target ExKernel's side-by-side process creation (A30). Its silent mode needs a serial number, so the
  trial installs through the GUI only.
* **After Effects CS4 needs a processor with SSE2**: on the lab VM's Pentium III the Master Collection installer
  offers it unchecked, "This product does not support PowerPC architecture CPU" -- Adobe's text for an unsupported
  processor, the same on Windows XP on that processor. Its install and run are tested on a Core 2 (QEMU -cpu Conroe).
* **After Effects CS4 (9.0) -- WORKS.** Installed as the 30-day trial from Adobe's Master Collection disc (Custom
  Install, After Effects with the shared components; the installer through ExSpoof; "2.0 GB of RAM or more" is a
  recommendation, as on Windows XP), it starts, takes the trial, and works: compositions, solids, effects (Fractal
  Noise), text layers (Times New Roman through the Character panel), the render queue -- a frame to PSD, a second to
  a lossless AVI ("Done", 6 seconds) --, importing that AVI back (720 x 480, 29.97 fps, "Millions of Colors"),
  saving a project; Photoshop opens After Effects' PSD. It loads comctl32 6.0.2600.5512 from WinSxS (A30). Fixes:
  - AfterFX.exe 9 and Adobe Media Encoder.exe 4 ship AdobeOwl.dll too: without an entry After Effects reported
    "Sorry. An unknown Object Windows Library error has occurred." while starting and then "After Effects has
    crashed" as its main window opened. `ExCompatCfg /preset adobecs4` now gives both Windows XP SP3 for their own
    CS4 product versions (aerender.exe has no version resource: no entry can be restricted to it).
  - Its file dialogs showed "My Documents" without a name -- as did every program given Windows XP SP3: B39.
  - The Known DLL rule had stopped working for every process ExKernel names (A30's records were keyed by a process
    id that Windows 2000 gives only at the first thread): fixed in A30.
  Not a Windows 2000 matter: "QuickTime functions will be disabled" (QuickTime is not installed -- the same message
  on Windows XP without it).
  - Its Windows Media importer, `Plug-ins\Format\WMImport.AEX`, could not load ("could not be loaded (126)", once
    per start): it imports WMVCore.DLL, the Windows Media Format runtime that every Windows XP has (9.0.0.4503 in
    SP3) and Windows 2000 does not. The installer now sets Windows XP's runtime up from the user's own XP SP3 media,
    as XP's wmfsdk.inf does (B40). With it After Effects lists "Windows Media (*.wmv;*.wma;*.asf;*.asx)" among its
    import types, imports a Windows Media Video 8 clip (320 x 240, 29.97 fps, 44.1 kHz stereo -- the frames and the
    sound as made), builds a composition from it, renders it with the "Windows Media" output module (Windows Media
    Video 9 and Windows Media Audio, "Done", 23 seconds) and imports that file back (15 fps, 48 kHz stereo);
    AfterFX.exe has system32's WMVCore.DLL, Windows XP's DRMClien.DLL and wmvdmod.dll loaded.

### B38. The window classes a side-by-side assembly provides for its process: Common Controls 6.0's own Button, Edit, Static, ListBox, ComboBox, ComboLBox and ScrollBar -- DONE (ExKernel, 2026-12-24); SUPERSEDED by B43 (2026-12-25)
**Superseded.** Windows XP's versioned window classes (B43) give a Common Controls 6.0 program its controls the way Windows XP does -- under version-specific names, also in a process that holds Windows 2000's comctl32.dll -- and the interposition below is removed. What follows is the record of the earlier fix.
**Symptom.** With A30 a program whose manifest asks for Common Controls 6.0 gets comctl32 6.0, yet its buttons,
edit controls and the other user controls were still user32's (CC6TEST's button-procedure check: the "Button"
window's procedure in user32, where Windows XP SP3 gives comctl32's), and Bridge CS4 lost the name of My Documents
in its favourites, its content panel and its path bar.

**Cause.** Common Controls 6.0 implements the user controls itself -- its manifest lists them among its
<windowClass> entries and its DllMain registers each (InitButtonClass and its siblings: RegisterClassW with
CS_GLOBALCLASS, ERROR_CLASS_ALREADY_EXISTS tolerated). user32 registers classes of the same names in every process
as application-global classes of its own instance -- measured with a probe on both systems: a program's
RegisterClassExW of a global "Button" fails with ERROR_CLASS_ALREADY_EXISTS on Windows XP SP3 and on Windows 2000,
UnregisterClassW("Button", user32) succeeds on both, and the program's class then serves CreateWindowEx("Button").
Windows XP keeps both by versioning the assembly's names: a class registered while a context with that name in its
window-class section is active becomes "6.0.2600.5512!Button" (user32's RegisterClassExWOWW, ClassNameToVersion),
and CreateWindowEx, the dialog manager and the class functions map a name through the caller's context the same
way (VerNtUserCreateWindowEx). Windows 2000's user32 maps no names, so 6.0's registrations failed.

**Fix (`modules/exkernel/exsxs_windowclass.c`).** Windows 2000's dialog manager creates controls through its own
internal path, which no user-mode layer reaches, so XP's versioned names cannot be had; what can be had is XP's
outcome for the process whose activation context names the assembly, where with A30 the assembly's comctl32.dll is
the process's only one: the plain names belong to it. At process start (ExKernel's, inside user32's initialisation,
which precedes comctl32's), every DLL the process default context redirects to an assembly file that provides
window classes, loaded by the static imports as the only module of its name, gets an import interposition on its
RegisterClassW and RegisterClassExW (its import table, in memory). When the module's registration of a class its
manifest lists is refused because user32 holds the name, user32's per-process class is unregistered -- its
description kept -- and the module registers again; should that fail too, user32's class is registered again, so
the process never lacks the class. Every other process and class, a class that still has windows, a module loaded
later by LoadLibrary (its DllMain runs inside the load, with no moment for an interposition) and a process that
also holds Windows 2000's comctl32.dll keep user32's controls.

**Validation.** CC6TEST: 7 of 7 -- the button-procedure check in comctl32 -- as on Windows XP SP3; CC5TEST 5 of 5
(user32's controls for a program without the manifest). Bridge CS4 names My Documents again everywhere; ExtendScript
Toolkit, Photoshop and Device Central run with 6.0's controls.

**Seen on the way (OPEN, no program found depending on it):** the desktop folder's GetDisplayNameOf for a
multi-level ID list with SHGDN_NORMAL -- CSIDL_PERSONAL's from SHGetSpecialFolderLocation -- answers Windows 2000's
"Documents and Settings" (STRRET_CSTR, the first level below the drive) where Windows XP answers "My Documents"
(Windows XP's CSIDL_PERSONAL is the desktop's My Documents item, and its file-system folders bind to the parent of a
multi-level list). SHGetFileInfo answers "My Documents" on both.

### B39. Windows' own modules keep the running system's version in a program given another -- DONE (ExVersion, 2026-12-24)
**Symptom.** In every program given Windows XP SP3 -- Notepad with an entry of its own, Photoshop CS4 and After
Effects CS4 (`/preset adobecs4`), the Office 2010 programs -- the common file dialog showed "My Documents" without a
name, in its places bar and in its "Look in" list; the same dialog in a program not given another version named it.

**Cause.** ExCompat gives a program its saved version through the PEB fields every version function reads, and
ExVersion answered every module of such a program that version -- Windows 2000's own DLLs included. Internet
Explorer 6's shlwapi.dll (6.0.2800.1106, which Windows 2000 has once Internet Explorer 6 is installed) chooses by it:
AssocCreate asks IsOS(OS_WHISTLERORGREATER) and, on Windows XP, hands each association query to shell32's
CLSID_QueryAssociations, a class only Windows XP's shell32 provides; Windows 2000's registry has no such class, and
every association query of the dialog failed. Traced in the running guest over QEMU's gdb stub (breakpoints on
shlwapi's IsOS and ExVersion's GetVersionEx, filtered to Notepad by the current process's image name): opening the
dialog made fifteen IsOS(18) calls from AssocCreate. Windows XP's compatibility layers do not give their version lie
to Windows' own modules: the shim engine applies a layer to the program's modules and by default leaves out every
module in System32 or WinSxS (its debug log names such a module "excluded ... because it is in System32/WinSXS";
ReactOS' shim engine, written after Windows', has the same default).

**Fix (`modules/exversion/exversion_location.c`, `exversion_answer.c`).** In a program given another version, a
module whose file lies in the system directory (or a folder below it) or in the side-by-side store is answered the
running system's own version, with Windows XP's rules -- as the Direct3D runtime already was, which the rule now
covers. The program's executable is always its own, wherever its file lies, and a module of a product the module
policy names keeps the policy's version wherever it lies (the XPS Document Writer's mxdwdrv.dll, under
system32\spool). The two folders come from the memory manager's name for ntdll.dll's mapped file
(NtQueryVirtualMemory, MemorySectionName), found once in ExVersion's DllMain; a module's own mapped-file name is
compared with them as the shim engine compares, RtlPrefixUnicodeString without case, on whole folder names. No path
is written in -- any drive, any name of the Windows folder, every language -- and no loader lock is taken.

**Validation.** VERSIONT (in the acceptance run): probesys -- a copy of VERPRB11.DLL put into the system directory
for the test and removed again -- gets Windows 2000's own answers, and with /given the running system's version with
Windows XP's rules, its DllMain included; shell-isos (shlwapi's IsOS(OS_WHISTLERORGREATER): FALSE on Windows 2000 in
both runs, TRUE on Windows XP) and shell-association (the document name of .txt files) in both runs -- 53 and 127
checks passed in upgrade acceptance #109, every Office 2010 application started. The host test
(`test/host/exversion_hosttest.py`) holds the shipped ExVersion.dll to Windows XP's and Windows 2000's kernel32 for
modules in the system directory, a folder below it, the side-by-side store, the same paths in other letter case, a
Windows folder called Windows on another volume, and the near misses (a folder named system32x, the Windows folder
itself, another volume's system32, a file the memory manager cannot name, the program's own executable in system32,
a policy module under system32): 109,474 checks in all, none failing. The running system's service pack is now read in ExVersion's
DllMain: in a presented process ExCompat later presents the registry's record of it (B31), which had made the
"running system" of such a process Windows 2000 SP3 -- VERSIONT /given reads the true one from its parent's PEB.
Notepad, After Effects CS4 and Photoshop CS4, given Windows XP SP3, name My Documents in their file dialogs again.

### B40. The Windows Media Format runtime, set up from the user's Windows XP SP3 media as XP's wmfsdk.inf does -- DONE (installer, 2026-12-24)

**Why.** Windows 2000 has no Windows Media Format runtime at all: no `wmvcore.dll` (the Format SDK: `WMCreateWriter`,
`WMCreateSyncReader`, `WMCreateProfileManager`, ...), no Windows Media codecs as DirectX Media Objects, no DMO runtime
(`msdmo.dll`, DirectX 8's), and a Windows Media DRM client of the Windows Media Player 6.4 era -- `drmclien.dll`
1.1.0.3917 and `drmstor.dll` 4.1.0.3917 -- that lacks what `wmvcore.dll` imports (`drmclien` ordinals 18-20; Windows
XP's exports 31 functions, Windows 2000's 15). Every program that reads or writes Windows Media files through the
Format SDK finds nothing: After Effects CS4's importer (`WMImport.AEX` imports `WMVCore.DLL`), Adobe Media Encoder's
WMV exporter, editors and games of the XP era. Windows XP sets the runtime up in `wmfsdk.inf` (copied from the XP SP3
CD's `I386\WMFSDK.IN_` and read): it copies the Format SDK and its parts, the codecs and -- "Downlevel", where
DirectX 8 has not put it -- `msdmo.dll` into system32; registers, from RunOnce after the restart, the network manager,
each codec (whose `DllRegisterServer` calls `msdmo!DMORegister`: `HKCR\DirectShow\MediaObjects`, keys named by the
class GUID without braces), the license acquisition proxy, the logging agent (`logagent.exe /RegServer`) and the
Format SDK; and writes the Format SDK's codec lists (`Reg.Codecs`: `HKCR\Windows Media\WMSDK\AudioEncode` -- wave
format tags 10, 304, 353, 354, 355 -- and `VideoEncode` -- MSS1, MSS2, MP4S, WMV1, WMV2, WMV3, WMVP --, each an empty
string, and the empty `AudioDecode` / `VideoDecode`). `syssetup.inf` registers `qasf.dll` (DirectShow's ASF reader and
writer and the DMO Wrapper filter) and the DRM files; `wmp.inf` registers `drmv2clt.dll`.

**How.** `tools/xp_system_payload.py` takes the 25 files from the user's own XP SP3 media (each checked to be of the
Windows Media Format 9 Series release, 9.0.0.45xx; `msdmo.dll` 6.5.2600.5512): `wmvcore`, `wmasf`, `wmidx`,
`wmnetmgr`, `laprxy`, `logagent.exe`, `qasf`, the decoders `wmvdmod`, `wmadmod`, `wmsdmod`, `wmspdmod`, `mpg4dmod`,
`mp4sdmod`, `mp43dmod`, the encoders `wmvdmoe2`, `wmadmoe`, `wmsdmoe`, `wmsdmoe2`, `wmspdmoe`, `msdmo`, `drmv2clt`,
`drmclien`, `drmstor`, and the error messages `wmerror`, `asferror` (in the media's language). The installer
(`modules/exsetupgui/exwrapsetup.c`, Section 10c "The Windows Media Format runtime") treats them as ONE unit:
* a Format SDK in system32 that ExWrapper does not hold is another program's runtime -- Windows Media Player 9 Series
  for Windows 2000 or a Format runtime redistributable (Microsoft's own Windows 2000 builds of the same code), or
  Windows Media Player 7.1's -- and the whole unit is left exactly as it is (Windows XP's copies need the augmented
  system DLLs; updating that program's files would leave it broken after an uninstall, the reason the Direct3D
  runtime is left to its owner); so is a DMO runtime another program put there (DirectX 8.1 / 9.0c for Windows 2000);
* otherwise the files go into system32 as shared files (SharedDLLs, the version counted), and once every file is in
  place the COM servers are registered in wmfsdk.inf's order (`kXpComServers`): at once when they load (an upgrade),
  else from RunOnce after the restart (a program server, `logagent.exe`, always from RunOnce); the codec lists are
  written as `Reg.Codecs` writes them ("XpWmfCodecLists" in the install record);
* `drmclien.dll` and `drmstor.dll` are Windows 2000's own, protected copies (Windows File Protection lists them in
  `sfcfiles.dll`; `laprxy.dll` and `logagent.exe` it lists only under `%ProgramFiles%\Windows Media Player`, so their
  system32 copies are not protected). Windows XP's replace them as a service pack replaces a protected file (Section
  10d): their hashes join this installation's catalog (`exwrapsys.cat`), they go in with the augmented system DLLs
  (WFP's cache, then a live swap -- `PrepareSystemFile` / `CommitSystemFile` since B42), Windows 2000's copies are backed up, each is
  recorded with its fingerprint ("Fingerprint.<name>") and registered after the restart (wmp.inf's
  `regsvr32 drmstor.dll / drmclien.dll`). Windows XP's export ordinals 1-10 under the same names as Windows 2000's
  (`DllMain`, `CanDecrypt`, `Decrypt`, `RequestLicense`, ...), which Windows 2000's `dxmasf.dll` and `drmstor.dll`
  import by ordinal, so Windows Media Player 6.4 keeps working with them;
* three registrations take over something Windows 2000 already has -- found by comparing a whole registry before
  the install with the same machine after install and uninstall (the first uninstall check of the runtime, run 110,
  found all three left behind): Windows Media Player 6.4 registers its own `logagent.exe` and `laprxy.dll` (in the
  Windows Media Player folder) -- the class XP's takes, `{07A774A0-6047-11D1-BA20-006097D2898E}`, its AppID and program
  ids, and the ILogAgent interface whose proxy is Windows 2000's `laprxy.dll` --, and XP's `logagent.exe /UnregServer`
  and `laprxy.dll`'s unregistration delete the class, its AppID, the program ids and the interface; `qasf.dll` names its WM ASF Reader in
  DirectShow's ASF signature (`HKCR\Media Type\{e436eb83-...}\{6B6D0801-...}`, Windows 2000's `dxmasf.dll` source
  before) and its unregistration leaves the signature naming a class that is gone; the codecs' `DMORegister` creates
  `HKCR\DirectShow\MediaObjects` and its category keys, which `DMOUnregister` leaves. Before the first registration
  the installer records the paths Windows 2000's logging agent and its proxy are registered under, the signature key
  (its name as written and every value) and whether a DMO registry existed ("XpWmfPrior*", "WindowsOwnServer.<file>";
  kept by upgrades);
* the uninstall unregisters every departing COM server first -- in the reverse order, while everything it runs on is
  still in place: a codec's `DllUnregisterServer` needs the DMO runtime, the Format SDK's needs Windows XP's DRM
  client -- and Windows XP's DRM client itself; after XP's logging agent and proxy are unregistered Windows 2000's
  register themselves again (`"<path>" /RegServer`, the proxy's `DllRegisterServer`, as its own setup did; the second
  uninstall check, run 111, found the ILogAgent interface still missing until the proxy was restored too) and each
  class's server value is written back exactly as Windows 2000's setup wrote it (run 112: the proxy's own
  registration writes its path without the quotes Windows 2000's setup put around it), after
  `qasf.dll` the ASF signature is written back as it
  was (unless something else changed it since), and once the codecs are gone the DMO registry's keys ExWrapper's
  registration created go when empty; it removes the codec lists, puts Windows 2000's `drmclien.dll` and
  `drmstor.dll` back (only while system32 holds the very files the install put there, by their fingerprints) and
  registers them again after the restart, as Windows 2000's `syssetup.inf` does; then the files go.

**Validation.** `test/wmftest.c` (WMFTEST, in the acceptance run) writes a two-second clip -- 320 x 240 pictures, red
then blue with a moving white block, and a 1 kHz tone -- with the Format SDK's writer under the system profile
"Windows Media Video 8 for Local Area Network (256 Kbps)" (`{BBC75500-33D2-4466-B86B-122B201CC9AE}`, as XP's
`wmvcore.dll` names it), so the encoder DMOs are found through their registration, and reads it back with the
synchronous reader as RGB24 pictures and PCM sound: on the Windows XP SP3 reference 11/11 (60 pictures, the middle of
an early one r=209 g=30 b=28, of a late one r=29 g=31 b=209, 65,536 sample frames, mean level 5840, a 23,054-byte
file); on Windows 2000 + ExWrapper after the installer's upgrade and restart the same 11/11, every number identical,
with `C:\WINNT\system32\DRMClien.DLL` -- Windows XP's -- loaded; likewise in upgrade acceptance runs #110-#113 (all 74
suites passing), whose uninstall checks end, from run 113, "the machine is as Windows had it" -- the whole registered
class tree identical to the machine before the install but for what the Office tests themselves register. (A picture identical to the previous one is stored as
none, and the reader returns none for it: the moving block keeps every picture new.) After Effects CS4 imports and
exports Windows Media files (B37). qasf.dll's registration makes the ASF byte pattern name the WM ASF Reader in
DirectShow (`HKCR\Media Type\{e436eb83-...}\{6B6D0801-...}`: `{187463A0-5BB7-11D3-ACBE-0080C75E246E}` in place of
Windows 2000's `dxmasf.dll` source, as on Windows XP); Windows 2000's own Windows Media Player 6.4 (`mplayer2.exe`)
answers as it did before the runtime came, compared on the same image with and without it: a Windows Media Audio
file reaches the audio renderer ("no audio hardware" on the lab machine, which has none), and Windows Media Video 7
and 8 clips are "no suitable decompressor" in both cases (Windows 2000's DirectShow did not play them before either). The uninstall check (`harness/uninstall_offline_check.py`) also checks that no COM
class names a payload file of system32 that is gone, that no DirectX Media Object stays listed (by itself or in a
category) whose class is gone, that no registration waits in RunOnce, that the codec lists are gone, that Windows
2000's `drmclien.dll` and `drmstor.dll` are back byte for byte in system32 and dllcache, and -- against the clean
image -- that the logging agent's class, AppID, interface and program id and DirectShow's ASF signature are as
Windows had them and no DMO registry is left where Windows had none.

### B41. InkBall from Windows XP Tablet PC Edition 2005 -- WORKS as it is (2026-12-24); the installer sets it up from the user's media (2026-12-25)

**What it is.** InkBall, the pen game of Windows XP Tablet PC Edition: you draw ink strokes with the pen -- or the
mouse -- and the balls bounce off them into the holes of their colour. The 2005 edition's (SP2) files are on its
Disc 2, `CMPNENTS\TABLETPC\I386` (read from the image archive.org keeps, en_win_xp_tabletpc_2005_disc2_vl.iso):
`INKBALL.EX_` (inkball.exe 1.7.2600.2180), the Tablet PC ink objects `INKOBJ.DL_` (InkObj.dll 2.7.2600.2180,
InkCollector / InkOverlay and the rest of the ink automation library), the pen input server `WISPTIS.EX_`
(wisptis.exe 1.7.2600.2180) and, in `TABLETPC.CAB`, the ink platform's proxy/stub `TpcPs.dll` 1.0.2201.0. How XP sets
them up, from Disc 1's `I386\TABLETPC.IN_` (tabletpc.inf, read) and its optional-component handler `TABLETOC.DL_`:
inkball.exe and wisptis.exe into system32, InkObj.dll and TpcPs.dll into `%CommonProgramFiles%\Microsoft
Shared\Ink`, the ink classes and interfaces registered (the INF's TPG.reg and complete.reg carry what the two DLLs'
own registration writes), and `wisptis.exe /regserver` run by tabletoc.dll.

**What it needs, and why it runs.** `tools/xp_program_import_audit.py` over inkball.exe, InkObj.dll, TpcPs.dll,
wisptis.exe (and tabsrv.dll, InkEd.dll, InkDiv.dll, the recognizers): not one static or delay-loaded import missing
on Windows 2000 + ExWrapper. InkBall draws with DirectDraw 7 (`DirectDrawCreateEx`, Windows 2000's DirectX 7);
InkObj.dll imports gdiplus.dll without a manifest of its own and gets the GDI+ assembly from the side-by-side store
through Windows XP's system default activation context, as on XP (B2); it also needs msvcp60.dll and atl.dll (both
present). The mouse reaches the ink through wisptis.exe, an out-of-process COM server started for the ink
collector: a low-level mouse hook (`SetWindowsHookExW(WH_MOUSE_LL)` at 0x0100F2EC) turns the mouse into the
"Mouse" tablet's packets, which InkObj in InkBall's process collects and renders; InkObj watches InkBall's window
with a WH_CALLWNDPROC hook of its thread. Windows 2000 has each of these.

**Setting it up** (from your own Tablet PC Edition 2005 Disc 2; X: the disc's drive), in a command prompt -- Windows
2000's own `expand` takes these files and the cabinet:

    expand X:\CMPNENTS\TABLETPC\I386\INKBALL.EX_ "%SystemRoot%\system32\inkball.exe"
    expand X:\CMPNENTS\TABLETPC\I386\WISPTIS.EX_ "%SystemRoot%\system32\wisptis.exe"
    md "%CommonProgramFiles%\Microsoft Shared\Ink"
    expand X:\CMPNENTS\TABLETPC\I386\INKOBJ.DL_ "%CommonProgramFiles%\Microsoft Shared\Ink\InkObj.dll"
    expand X:\CMPNENTS\TABLETPC\I386\TABLETPC.CAB -F:TpcPs.dll "%CommonProgramFiles%\Microsoft Shared\Ink"
    regsvr32 "%CommonProgramFiles%\Microsoft Shared\Ink\InkObj.dll"
    regsvr32 "%CommonProgramFiles%\Microsoft Shared\Ink\TpcPs.dll"
    "%SystemRoot%\system32\wisptis.exe" /regserver

then start `inkball.exe`. A machine with Office 2010 already has the ink platform: Office installs the same
InkObj.dll 2.7.2600.2180, TpcPs.dll 1.0.2201.0 and wisptis.exe for Windows XP (its "WISPHidden" feature; "Office
2010: Office's ink components", below), so there `inkball.exe` alone is enough. To take it away: `wisptis.exe /unregserver`,
`regsvr32 /u` of the two DLLs, then delete the four files (not on a machine where Office installed them).

**The installer sets it up (2026-12-25)**, the way it sets up the Windows Media Format runtime from the XP SP3 media
(B40): `tools/tabletpc_payload.py <Disc 2 .iso | Disc 2 folder | its I386 folder>` takes the five files from the
user's own Disc 2 (inkball.exe, wisptis.exe and InkObj.dll expanded, TpcPs.dll and inkball.chm out of TABLETPC.CAB;
each checked -- an x86 image of the expected release, the help a compiled HTML help file) into `build/xp_tabletpc/`,
`assemble_package.sh` copies them into the package's `tabletpc\`, and the installer's Section 10l puts them where
tabletpc.inf puts them: inkball.exe and wisptis.exe in system32, inkball.chm in `<Windows>\Help`, InkObj.dll and
TpcPs.dll in `<Common Files>\Microsoft Shared\Ink` (Common Files by its real name: the shell's
CSIDL_PROGRAM_FILES_COMMON, the registry's CommonFilesDir, %CommonProgramFiles%). Each file is a shared file counted
in SharedDLLs as in Section 10c (the same or a newer copy kept, an older one updated); the ink platform is registered
as XP's setup registers it -- the two DLLs' DllRegisterServer, `wisptis.exe /RegServer` -- from RunOnce at the logon
after the restart (InkObj.dll needs GDI+ from the side-by-side store, so ExWrapper's loader), the DLLs at once on an
upgrade; and the "InkBall" shortcut -- its name and tip from inkball.exe's own strings 15051 / 15052, XP's
DisplayResource and InfoTip -- goes beside Windows 2000's own games, in the Start menu group the machine's
`inf\games.inf` names (Games_GROUP: "Accessories\Games", German "Zubehör\Spiele", ...; read with SetupAPI, so
every language finds its own). The ink platform is shared: a machine whose InkObj.dll or wisptis.exe another program
put there (Office 2010) keeps its platform -- not touched, counted or registered again -- and gets InkBall alone. The
record (TabletPcFile<i> with the version counted, TabletPcInkPlatform, TabletPcShortcut, the folders created) lets
the uninstaller unregister the servers whose files go (in the reverse order), give each reference back (a file goes
when no other program counts it and it is still the version counted; at the restart when in use), and remove the
shortcut and the folders it created. `test/inktest.c` (INKTEST.EXE, in the acceptance run) checks the result as
InkBall uses it: inkball.exe 1.7.x and the recorded shortcut, an InkCollector (by IDispatch, member names) on a
window of its own, enabled -- which starts wisptis.exe through COM and TpcPs.dll's proxies --, and a stroke drawn
with the mouse through SendInput read back as ink (Ink.Strokes.Count >= 1).
Lab session 41a (the Photoshop lab machine: an earlier ExWrapper, Office 2010's ink platform), upgraded with the
current package: "InkObj.dll 2.7.2600.2180 / TpcPs.dll 1.0.2201.0 / wisptis.exe 1.7.2600.2180 ... Done" (Office's
copies, logged and left to it), inkball.exe and inkball.chm installed and recorded, TabletPcInkPlatform 0, the
shortcut in `All Users.WINNT\Start Menu\Programs\Accessories\Games` (the profile folder's real name), INKTEST 7 of
7 on Office's InkObj.dll. Lab session 41c (a clean Windows 2000 SP4 + Rollup 1 + Internet Explorer 6 SP1, no
Office), a fresh install: the Ink folder created and recorded, the five files counted (SharedDLLs 1 each), the
three registrations run from RunOnce at the first logon (InkCollector's InprocServer32 the new InkObj.dll, AppID
wisptis.exe), INKTEST 7 of 7 on ExWrapper's own platform. Its uninstall check (harness/run-uninstall-check.sh, whose
offline half now compares the Tablet PC payload's files, their SharedDLLs counts and the InkBall shortcut with the
image the installation was made on, and looks for ink classes registered to a missing file) found InkObj.dll's 32
classes left behind: the installer called its DllUnregisterServer in its own process without COM, and InkObj.dll,
built with ATL, writes and removes its keys through ATL's registrar -- without COM its DllUnregisterServer answers
S_OK and removes nothing, its DllRegisterServer CO_E_NOTINITIALIZED (session 41e, a probe calling it both ways).
The installer now calls every COM server's DllRegisterServer / DllUnregisterServer with OLE initialised on the
calling thread, as regsvr32 does (CallServerEntry, one helper for every in-process registration). Session 41g
(an upgrade over ExWrapper's own platform: the DLLs registered at once, the references not counted twice, INKTEST 7
of 7) and its uninstall check: clean -- the classes, the files, the Ink folder and the shortcut gone, the games group
as Windows had it. Upgrade acceptance #114 (the Office master: Office's platform left to it): INKTEST 7 of 7, and its
uninstall check clean, Office's InkObj.dll, TpcPs.dll and wisptis.exe and their SharedDLLs counts as before the
installation.

**Validated.** Lab sessions 39-40 (Windows 2000 SP4 + Rollup 1 + ExWrapper, the current package): InkBall starts,
its levels play, ink strokes drawn with the mouse appear and the balls bounce off them; on a first start right
after the setup, after restarts, and under LTRACE (no exception, no failed load; InkObj, GDI+ from WinSxS, TpcPs and
Direct3D's D3DIM700 in InkBall, HID and SetupAPI in wisptis.exe). Session 40b took a machine's earlier ink platform
away first (wisptis /unregserver, the DLLs unregistered, the files and the Ink folder deleted) and set InkBall up
with exactly the commands above from the disc's own files. The same files set up the same way on Windows XP SP3
(the reference VM, not the Tablet PC Edition): the same game, the same strokes. Its board is taller than an
800 x 600 screen on both systems (made for the Tablet PCs' 1024 x 768). Windows Vista's InkBall (6.0) is another
program: it asks for Vista's game licensing (B11).

### B42. Setup stopped a VirtualBox machine with a blue screen, on a full disk, and Windows no longer started -- FIXED (ExNtos.sys and the installer, 2026-12-25)

**What happened.** A user installed the 2026-12-25 package (commit 9bf0edd) on a VirtualBox Windows 2000 SP4 + Rollup 1
(two processors, `ntkrnlmp.exe`, the Windows folder `C:\WINDOWS`, Office 2010, VirtualBox 7.2's Guest Additions). Setup's
log: the modules, the assemblies, Windows XP's files and InkBall Done; of the system DLLs ACTIVEDS, ADVAPI32, COMCTL32
Done, then CRYPT32 ... PSAPI mostly Failed; then the log stops -- a blue screen -- and from then on every start ended in
STOP 0x4C with `c000021a`. The user sent the machine's disk.

**The blue screen** (`C:\WINDOWS\Minidump\Mini122526-01.dmp`, written from the paging file once a rescued copy of the
disk started; read with a small minidump reader): STOP 0x50 PAGE_FAULT_IN_NONPAGED_AREA (`bff5d754`, read, `bdb6f4ba`) at
08:50:08 UTC, in the System process's worker thread that runs a driver started at run time: ExNtos.sys+0xB4BA
(`ExnRebindXpDriverImage`), called from +0xB596 (`ExnStartXpWmiProviders`). Setup starts ExNtos.sys at once
(`StartServiceW`); its DriverEntry binds the drivers built for Windows XP that are already loaded to Windows XP's WMI
callback contract (A23, `exntos_wmiprovider.c`) and read every such driver's import descriptors.
`bff5d754` is VBoxGuest.sys+0x44754 -- its import descriptors, in its INIT section, which the kernel frees once a
driver's DriverEntry has returned (`MmFreeDriverInitialization`). At boot ExNtos.sys starts before the drivers it would
read have run, so no boot and no test machine (QEMU, no VirtualBox driver) ever showed it. **Reproduced** in the lab
(session 45): INITIMP.SYS, a driver built for Windows XP whose import tables lie in its discardable INIT section, started
first, then the user's ExNtos.sys -- STOP 0x50 at ExNtos.sys+0xB4BA, +0xB596 on the stack, as on the user's machine.

**Why Windows then no longer started.** C: had 4,456,448 bytes free when Setup began; the copies failed one after
another, and the files written in the last seconds before the stop never reached the disk: system32's `winspool.drv`
(119,808 bytes of zeros, already renamed into place), `drmclien.dll`, `drmstor.dll`, and the backups of the last two --
zeros. The restart queue (`PendingFileRenameOperations`, with `AllowProtectedRenames`) still held the install's
operations, among them a three-step swap of `rpcrt4.dll` (rename it aside, move `rpcrt4.dll.new` in, delete the aside
copy). The disk showed the queue worked through at the first boot -- WFP's cache copy of ntdll.dll was already the
augmented one, the aside copies gone, `rpcrt4.dll` the augmented copy -- and that boot stopped before the emptied value
reached the disk; the next boot worked through it again: renamed the live `rpcrt4.dll` aside, found no `.new`, deleted
the aside copy. Without rpcrt4.dll csrss could not start winlogon (NtRaiseHardError `c0000135` 'RPCRT4.dll', then
`c000021a` "The Windows Logon Process system process terminated unexpectedly with a status of 0x00000080", caught with
gdb on a copy booted in QEMU with VirtualBox's PIIX4 south bridge); with rpcrt4.dll back, userinit and the services
stopped at `c000007b` "WINSPOOL.DRV is not a valid Windows image". On a clean Windows 2000 filled to its last 30 MB (lab
session 42) the same package ran to its end -- no blue screen there -- with the same cascade of "Failed" lines and one
worse: Windows Installer 4.5's `msi.dll` Failed while `msiexec.exe`, `msimsg.dll` and `msisip.dll` were put in place.

**Fixes.**
* `modules/exntos/exntos_wmiprovider.c` (`ExnRebindXpDriverImage`; now `exntos_imports.c`, ExnBindXpDriverImage, for
  every part that binds such drivers): only memory the kernel keeps mapped is read. The
  entries to rebind are found in the import address table itself -- every call the driver makes reads it, so it never
  lies in a discardable section -- through the IAT data directory, checked to lie in one section that is not
  discardable (`ExnImageRangeIsResident`); only an image without that directory is walked by its import descriptors, each
  read only where it is resident. Lab session 45 with the fixed driver: "ExNtos started", no stop.
* `modules/exsetupgui/exwrapsetup.c`:
  - **free space first** (Section 10m, `DiskSpaceIsEnough`): before anything changes, Setup asks for every file of the
    package once, a second copy of each system file it replaces (Windows keeps its own, renamed aside, until the
    restart), two more of those on the install directory's volume (the backup, the augmented copy kept in `sysaug`) and
    64 MB for Windows itself; short of that it stops with `EX_STR_NEED_DISK_SPACE` (the drive, the megabytes needed and
    free; in all fifteen languages) and exit code 8;
  - **durable copies** (`CopyFileDurably`; `WriteWholeFile` flushes too): every staged copy, backup, WFP cache copy and
    restart-time copy is flushed to the disk (`FlushFileBuffers`) before anything renames, queues or records it; a
    backup is written beside the old one and renamed over it only then (`RefreshBackupDurably`);
  - **no restart operation that does harm twice**: the three-step swap (`SchedulePendingReplaceAside`) is gone. The two
    files whose WFP cache copy WFP holds open (ntdll.dll, kernel32.dll) are swapped live like every other -- this
    installation's catalog makes WFP accept them, its watcher is stopped for the session, the KnownDLLs sections keep
    every process on the images of the boot until the restart -- and only their cache copies wait for the restart, as
    one move of a staged copy. Every queued operation is now a move of a staged copy or a delete: worked through a
    second time it finds no source and changes nothing;
  - **all or nothing**: the system DLLs and Windows XP's DRM client are replaced as one set -- every file prepared
    (`PrepareSystemFile`: the original backed up, the new copy staged beside it, both on the disk) before any is
    committed (`CommitSystemFile`: WFP's cache copy, then the live rename-aside) -- and the Windows Installer 4.5
    binaries as another; a file that cannot be prepared leaves Windows' own files in place, all of them;
  - **never a damaged backup**: a backup is kept only when it is an executable image (`FileIsExecutableImage`), taken
    again from system32 while system32 holds Windows' own copy, and never taken from a file that is ExWrapper's
    (`FileIsExWrappers`: augmented, or recorded); the uninstall never puts a damaged backup back -- it makes it again
    from WFP's cache copy when that is Windows' own (`RepairBackupFromCache`), otherwise leaves system32's file, and
    stops with nothing changed when system32 holds ExWrapper's file and Windows' copy is lost;
  - **the kernel driver's service recognized without the record** (`KernelDriverServiceIsExWrappers`: a kernel driver
    with ExWrapper's display name and image path): the stopped install left its service but no install record, and
    the rescue below disables it. Its first version read the service's configuration into a byte buffer at an odd
    address; the RPC runtime places the structure at the next aligned address while advapi32 reads it from the one it
    was given, and Setup stopped inside advapi32 with an access violation (lab sessions 46-47, Dr. Watson's log:
    `mov cx,[eax]` with eax = ff000000 at advapi32+0x849E). The buffer is now a union with the structure, and the
    version-resource buffer of `GetFileVersion4` is DWORD-aligned too.

**Rescue of a machine an earlier install left unbootable** (what the user was sent, as `ExWrapperRescue.iso`: their own
backups of the eight system files whose copies in system32 were damaged or augmented, and the Windows Media DRM client
from the Windows 2000 SP4 CD). Start from the Windows 2000 CD, Repair, Recovery Console, log on to the installation; with
E: the rescue CD:

    cd \WINDOWS\system32          (the installation's own Windows folder: WINNT on most machines)
    copy E:\RPCRT4.DLL rpcrt4.dll
    copy E:\RPCRT4.DLL rpcrt4.dll.new
    copy E:\WINSPOOL.DRV winspool.drv
    copy E:\DRMCLIEN.DLL drmclien.dll
    copy E:\DRMSTOR.DLL drmstor.dll
    copy E:\ADVAPI32.DLL advapi32.dll
    copy E:\COMCTL32.DLL comctl32.dll
    copy E:\ACTIVEDS.DLL activeds.dll
    copy E:\HID.DLL hid.dll
    copy E:\MSAFD.DLL msafd.dll
    copy E:\NTDLL.DLL dllcache\ntdll.dll
    disable ExNtos
    exit

`rpcrt4.dll.new` is there for the queue the stopped boot left: worked through once more, it puts the same file back.
Validated on a copy of the user's disk (lab session 44): the rescued copy starts to the desktop, Windows saves the
minidump above. Free some space (the user's `%TEMP%` held 595 MB; their 2 GB paging file filled the rest), then run the
new Setup.

**Validated.** Lab session 43 (a clean Windows 2000 SP4 + Rollup 1 + IE6 SP1): filled to its last 30 MB, Setup refused --
"Setup needs 226 MB free on C:\, and only 30 MB is free" (before the estimate below was tightened), exit code 8 -- and
nothing changed (no install directory, record, staged copy or queued operation); with the space back, the install
(exit code 0; ntdll.dll and kernel32.dll swapped live), then two restarts: every system DLL in system32 and in WFP's
cache the staged augmentation, nothing left in the queue, no `.exnew` / `.exwold` / `.new` file, no stop (gdb on
KeBugCheckEx). The augmented copies are at most about 20 KB larger than Windows' (kernel32, msvcrt), so the estimate
counts 64 KB per DLL. Lab session 45: the stop reproduced with the user's ExNtos.sys and gone with the fixed one.
Lab session 47: a clean Windows 2000 with the service a stopped install leaves (disabled, no record): Setup exit code
0, "Windows XP kernel features ... Done". Lab session 48, **the user's own disk** (a fresh copy, rescued with the commands
above, booted in QEMU with two processors and VirtualBox's PIIX4, Setup started at the Administrator's logon): with
4 MB free, "Setup needs 145 MB free on C:\, and only 4 MB is free", exit code 8, nothing changed; with the Temp folder
emptied, exit code 0 and not one "Failed" line; after the restart every system DLL in system32 and in WFP's cache the
staged augmentation, the restart queue empty, ExNtos.sys a boot driver (Start 0, "System Reserved") on both
processors, no stop. (Session 46, the version with the buffer above, stopped after the system DLLs were in place: the
machine still started and its system DLLs were all the augmented ones -- the set-at-once replacement holding.)
Lab session 49, the final build on a clean machine: refused at 30 MB free ("Setup needs 145 MB"), installed, clean
after the restart. Upgrade acceptance #115 (the Office 2010 master): all 75 test programs pass, all 10 Office
applications start, OFFDOC 38 of 38; its uninstall check clean (27 originals compared, "the machine is as Windows
had it").


### B43. Windows Explorer's folder windows without icons, the Windows logo drawn black, Explorer crashing -- FIXED: Windows XP's versioned window classes (ExUser) and Internet Explorer 6's shell modules on Windows 2000's common controls (ExKernel), 2026-12-25
**Symptom (the user's screenshot).** Folder windows -- "My Computer", a folder on the desktop -- with empty file lists,
toolbar buttons with their text and no icons ("Back", "Search", "Folders"), a black rectangle where the animated
Windows logo belongs; then Explorer crashed. Reproduced on a clean Windows 2000 SP4 + Rollup 1 + Internet Explorer 6
SP1 with the package installed (lab session 50): the toolbar buttons without icons.

**Cause.** Two comctl32.dll versions in one process with one set of class names. explorer.exe and Windows 2000's
shell32.dll use Windows 2000's comctl32.dll 5.81. Internet Explorer 6's browseui.dll and shdocvw.dll -- the folder
windows, the taskbar's toolbars, the Start menu's menu bands, the address bar -- carry the manifest Windows XP gives
them (resource 123, naming Common Controls 6.0; the same files ship in Windows XP SP1), and the shell's isolation code
(SHFusion) builds a context from it whenever CreateActCtxW exists. On Windows 2000 it did not; with ExWrapper's
activation contexts it does, so they loaded Common Controls 6.0 beside 5.81. A probe reading each class's module in a
folder window (lab, WNDOWNER): ToolbarWindow32, ReBarWindow32, msctls_statusbar32 and SysListView32 belonged to 5.81,
ComboBoxEx32 to 6.0 -- whichever version registered a name first owned it for the whole process, Windows 2000's user32
knowing no versions. browseui's toolbars were 5.81's, fed browseui's 6.0 image lists (no icons, the logo black); with
other start-up orders (shell extensions that load 6.0 early) shell32's file list became 6.0's, fed shell32's 5.81
system image list -- the empty windows and the crash. The two implementations cannot draw each other's image lists.

**What Windows XP does** (user32.dll and win32k.sys 5.1.2600.5512, reverse engineered with their symbols, details in
`modules/exuser/exuser_versionedclass.c`): an activation context's window-class section maps a class name to the
version-specific name "<assembly version>!<class>" ("6.0.2600.5512!SysListView32") and the DLL that registers it.
RegisterClass(Ex), CreateWindowEx and the dialog manager (VerNtUserCreateWindowEx, with an on-demand
RegisterClassNameW of the named DLL), UnregisterClass and GetClassInfo(Ex) map every name through the calling thread's
contexts (ClassNameToVersion); win32k keeps the plain name beside the versioned one and answers it to GetClassName,
RealGetWindowClass and GCW_ATOM, returns the plain name's atom from RegisterClass(Ex) and GetClassInfo(Ex), and
compares plain names in FindWindow(Ex). The loader runs each module's DllMain under its own activation context.

**Fix, part 1 -- Windows XP's versioned window classes (ExUser, `exuser_versionedclass.c`, `exuser_dialogtemplate.c`;
ExKernel's and ExNtdll's activation contexts).** The window-class records of the contexts are Windows XP's
(`include/exsxs.h` EXSXS_WINDOW_CLASS_REDIRECTION, built from each manifest's <windowClass> entries with the
assembly's version; FindActCtxSectionStringW returns the same record XP does). The augmented user32.dll repoints
RegisterClass(Ex)W/A, CreateWindowExW/A, UnregisterClassW/A and GetClassInfo(Ex)W/A (already ExUser's) and now
GetClassNameW/A, RealGetWindowClass(W/A), GetClassWord, FindWindow(Ex)W/A and the ten dialog functions
(CreateDialog(Indirect)Param(W/A/AorW), DialogBox(Indirect)Param(W/A/AorW); originals at user32 ordinals 1126-1145).
Each does what XP's user32 does, through Windows 2000's own routines; the plain name's atom is that name's atom in the
table window classes share with the registered clipboard formats. Windows 2000's dialog manager creates its controls
through its own internal path, so the dialog functions give it a copy of the template in which each class a context
maps carries its version-specific name (with the 3-D edge XP's dialog manager gives a ComboBox named by ordinal);
a template nothing in it maps goes as it is. Windows 2000's loader runs DllMain under no context, and win32k finds a
global class by its name alone: a module unregistering a class it registered under a version-specific name, with no
context naming it, reaches its own class first (the registrations are remembered per module) -- Common Controls 6.0
unloaded by FreeLibrary no longer leaves its classes pointing into a freed DLL, nor takes user32's Button away.
B38's interposition, which gave a Common Controls 6.0 process the plain names, is superseded and removed
(`modules/exkernel/exsxs_windowclass.c`).

**Fix, part 2 -- Internet Explorer 6's shell modules keep Windows 2000's common controls (ExKernel,
`exsxs_shellmodules.c`).** Versioned classes keep each version's controls apart, which is what Windows XP needs; but
browseui.dll and shdocvw.dll show shell32's data in their own controls (the Quick Launch and address bar icons, the
Folders and Favorites panes, the Start menu's menu bands), and on Windows 2000 that data is 5.81's. With part 1 alone
the Start menu lost its icons and drew its banner black, Quick Launch lost its icons (lab session 51). On Windows XP the
same two files run with XP's shell32.dll 6.0; on Windows 2000 they always ran with 5.81, CreateActCtxW not existing.
CreateActCtx from the manifest of these two modules in the system directory -- by resource or by file -- now gives
Windows 2000's answer to their isolation code (INVALID_HANDLE_VALUE, ERROR_PROC_NOT_FOUND, which SHFusion and the SDK's
IsolationAware wrappers take for "no side-by-side"): they run exactly as Internet Explorer 6 runs on Windows 2000, with
5.81 for everything, as shell32.dll does. Every other module keeps its contexts (Windows XP's credui.dll in the same
folder carries resource 123 too and keeps Common Controls 6.0).

**Where it differs from Windows XP.** A window's creation context is not activated around its window procedure:
Windows 2000's shell32 creates its file list from inside Internet Explorer 6's windows, and with XP's rule it would get
browseui's context -- so a Common Controls 6.0 control makes the children it creates after its own creation under the
caller's context (usually none: Windows 2000's classes). MessageBox's buttons, created by Windows 2000's internal dialog
path, stay user32's (both draw the classic look). A failed mapping leaves the class as it is where XP fails the creation.

**Validation.** `test/versionedclasstest.c` -- VCLSTEST.EXE (a program whose manifest names Common Controls 6.0: the
record, CreateWindowExW("Button"), GetClassNameW/A and RealGetWindowClassW, GCW_ATOM, GetClassInfoExW, FindWindowExW/A,
an in-memory and a resource dialog with controls named by ordinal and by string) and VCLSMIX.EXE (Windows' own
comctl32 from the start, Common Controls 6.0 loaded under a context built from resource 123: both versions' controls
alive together, FindWindowEx walking to both, dialogs under and outside the context, 6.0 unloaded and loaded again).
Windows XP SP3: 9 of 9 and 9 of 9. Windows 2000 with the previous package: VCLSMIX 6 of 9 -- under the context
5.81's list view and toolbar and user32's button, the dialog's controls the same, and Common Controls 6.0's classes
never its own (the bug, reproduced). Windows 2000 with this package: 9 of 9 and 9 of 9, every answer XP's (the atom of
"Button" 0xC017 on both, the combo box's style and extended style the same). CC6TEST 7 of 7, CC5TEST 5 of 5.
Lab session 51 (the machine of session 50, upgraded): folder windows with their toolbar icons, the address bar's icon,
the animated logo, the file list's icons, Quick Launch's icons and the Start menu as Windows 2000 draws them.
Upgrade acceptance #116 with this package: every test program passes and every Office application starts, but Excel
and Publisher no longer started for automation (OFFDOC 25 of 28) -- B44, fixed in the same package; VCLSMIX gained
its tenth check (module-context) there. Lab session 52 and upgrade acceptance #117 (B44) repeat these checks with the
final package.

**InkBall's pointer (the user's second question) -- as on Windows XP, not a fault.** InkBall hides the mouse pointer
itself while it is over its window: its window procedure calls ShowCursor(FALSE) at the first WM_MOUSEMOVE and asks for
WM_MOUSELEAVE (TrackMouseEvent), where it calls ShowCursor(TRUE) (inkball.exe 1.7.2600.2180 read with its symbols,
MainWndProc). The ink drawn is the pointer. Windows XP SP3 with the same files shows the same (lab: no pointer over the
board, the arrow over the desktop).

**Seen on the way (OPEN, no program found depending on it).** Windows XP's loader applies a module's resource-2
manifest to that module's own static imports -- an executable's included: VCLSMIX built with its manifest as resource 2
got Common Controls 6.0 for its static import on XP. ExWrapper's loader integration uses resource 2 for DLLs only
(`exsxs_loader.c`); an executable is given its resource 1 / external manifest. Executables carry their manifest as
resource 1 (Visual Studio's default).

### B44. Excel and Publisher no longer started for automation with the B43 build ("Not enough memory to run Microsoft Excel") -- FIXED: every module's own activation context (ExNtdll, ExKernel) and a versioned class registered at its first use (ExUser), 2026-12-25
**Symptom (upgrade acceptance #116, the B43 package).** OFFDOC 25 of 28: `CreateObject("Excel.Application")` and
`CreateObject("Publisher.Application")` failed with 0x1AD ("ActiveX component can't create object"), and the System
log had DCOM 10010 for both servers ("did not register with DCOM within the required timeout"). Started by hand as
DCOM starts it (`EXCEL.EXE /automation -Embedding`, lab, with a probe listing the process's windows), Excel showed
"Not enough memory to run Microsoft Excel. Please close other applications and try again." and waited there.
Word, PowerPoint, Access and every application started normally (OSMOKE 10 of 10) were not affected.

**Cause (a hardware breakpoint on MessageBoxW through QEMU's gdb stub, then Excel's and mso.dll's code read in the
lab).** At an automation start EXCEL.EXE creates a combo box and scroll bars of its own (EXCEL.EXE+0x1B661, class
"COMBOBOX") under the activation context of its manifest resource 3 (ISOLATIONAWARE_NOSTATICIMPORT, naming Common
Controls 6.0 6.0.1.0, which publisher policy binds to 6.0.2600.5512). With Windows XP's versioned classes (B43) the
name is "6.0.2600.5512!ComboBox", a class no loaded DLL had registered: CreateWindowExW failed, and Excel reports a
failed window as lack of memory. On Windows XP, Common Controls 6.0 is loaded by then: mso.dll's start-up asks
`QueryActCtxW(QUERY_ACTCTX_FLAG_ACTCTX_IS_ADDRESS | QUERY_ACTCTX_FLAG_NO_ADDREF, <an address of its own>, ...)` for
the context the loader keeps for it (its resource-2 manifest: the Visual C++ 2008 runtime and Common Controls 6.0),
activates it, asks `FindActCtxSectionStringW` whether that context names Comctl32.dll, and loads it -- comctl32 6.0's
DllMain registers all its classes under that context, so under their version-specific names (mso.dll 14.0.4734.1000
+0x63A4..+0x6436). Two steps of that were missing on Windows 2000: the IS_ADDRESS question found no context (ExNtdll
kept none for modules), and kernel32 has no `FindActCtxSectionStringW` -- deliberately: the Visual C++ 2005/2008
runtimes their Windows 2000 redistributables install in system32 refuse to start (R6034) once that name resolves in
kernel32 (B2) -- so mso.dll's own code skips the load. Windows XP SP3, asked to create a Common Controls 6.0 class under
a context before 6.0 is loaded, fails too: ERROR_CLASS_DOES_NOT_EXIST (VerNtUserCreateWindowEx loads the DLL, finds no
RegisterClassNameW in comctl32 6.0.2600.5512 and frees it again -- B43; measured with VCLSLAZY below).

**What Windows XP does** (ntdll.dll and kernel32.dll 5.1.2600.5512, reverse engineered). kernel32's DllMain gives the
loader its manifest prober, `LdrSetDllManifestProber(BasepProbeForDllManifest)`. LdrpWalkImportDescriptor calls it for
every module it maps (the executable only when the process has no default context): an RT_MANIFEST resource 2 (any
language, found with LdrFindResourceDirectory_U) gives the context CreateActCtxW makes with
ACTCTX_FLAG_RESOURCE_NAME_VALID | ACTCTX_FLAG_HMODULE_VALID, lpSource = the module's full path, lpResourceName = 2,
hModule = its base; a module without one gets the context active on the loading thread (RtlGetActiveActivationContext,
none when no frame is active). The answer is kept in the loader entry (LDR_DATA_TABLE_ENTRY.EntryPointActivationContext)
and activated while the module's imports are resolved and around its DllMain. RtlQueryInformationActivationContext with
flag 2 (IS_HMODULE: the handle must be a loaded module's base, LdrpCheckForLoadedDllHandle) or 4 (IS_ADDRESS:
RtlPcToFileHeader) returns that context -- STATUS_DLL_NOT_FOUND when no module matches; the basic-information answer is
referenced for the caller unless 0x80000000 (NO_ADDREF) is given -- and kernel32's QueryActCtxW maps its own flags to
those (4, 8, 0x10 -- or the older 1, 2, 3 -- to 1, 2, 4), with its argument checks before the call.

**Fix, part 1 -- every module's own activation context (ExNtdll `exntdll_sxsmodule.c`; ExKernel `exsxs.c`,
`exsxs_loader.c`).** ExNtdll exports XP's `LdrSetDllManifestProber`; ExKernel gives it XP's prober
(`ExSxsProbeForDllManifest`, the same lookup and the same CreateActCtxW call) when it resolves the engine. Windows 2000's
loader entry has no field for the answer, so ExNtdll keeps one record per module, keyed by base, with the image's size
and link time stamp so that a module mapped later at the same base never inherits it. ExKernel's LoadLibrary layer
reports each module a LoadLibrary returns (`ExNtdllSxsNoteModuleLoaded`); one that call mapped (load count 1) and that
has no resource-2 manifest keeps the frame active at that moment. The prober runs the first time a module's context is
asked for -- the same resource, the same call, so the same context; no LoadLibrary pays for one nobody asks for.
`RtlQueryInformationActivationContext` takes XP's ntdll flags now (IS_HMODULE / IS_ADDRESS answered from those records;
STATUS_INVALID_PARAMETER_1 / _2 as XP; the caller's reference as XP), and `QueryActCtxW` maps kernel32's flags to them
as XP's does. mso.dll gets its context as on XP.

**Fix, part 2 -- a versioned class registered at its first use (ExUser `exuser_versionedclass.c`,
`exuser_dialogtemplate.c`).** mso.dll still cannot load Common Controls 6.0 the way it does on XP (kernel32 keeps
`FindActCtxSectionStringW` out, above). So when a context maps a class name to a version-specific class nobody
registered, ExUser loads the DLL the context names for it -- Windows XP's on-demand step -- and takes the DLL's own
initialisation for the registration when the DLL has no RegisterClassNameW: comctl32 6.0 registers every class it has
in its DllMain, under the context active on the loading thread, the one that mapped the name. The creation is tried
again; a DLL that registered the class stays loaded (as XP keeps the DLL once a creation needed it), one that did not is
freed. The dialog functions make each class a template maps registered before Windows 2000's dialog manager creates the
controls. Excel ends with what it has on XP: Common Controls 6.0 loaded, its classes under their version-specific
names, its combo box 6.0's.

**Where it differs from Windows XP.** A Common Controls 6.0 class used under a context before 6.0 is loaded is created
(XP: ERROR_CLASS_DOES_NOT_EXIST -- there the program's own code loads 6.0 first, which Windows 2000's kernel32 cannot let
it do). A DLL mapped as a dependency of the module LoadLibrary loads is not reported, so without a resource-2 manifest
it has no context of its own (XP: its importer's); an isolation-aware DLL then looks for its resource 3, as it does
whenever the answer is NULL. A resource-2 context that cannot be built (an assembly it names is not installed) leaves
the module without one (XP refuses to load the DLL). The stored context is not activated around DllMain or the import
resolution (ExKernel's loader layer gives imports their assemblies through the search path, B2).

**Validation.** `test/versionedclasstest.c`: VCLSMIX's new check "module-context" (VCLSDLL.DLL, a DLL whose manifest is
resource 2: IS_HMODULE and IS_ADDRESS give the same context, under which "Button" is 6.0's; the executable, without a
default context or resource 2, has none; a handle that is no module's fails with ERROR_MOD_NOT_FOUND; without NO_ADDREF
the caller's reference) -- Windows XP SP3 and Windows 2000 give the same answers (VCLSMIX 10 of 10 on both); VCLSLAZY
(EXCEL.EXE's situation, by window and by dialog): Windows 2000 3 of 3 and 3 of 3, Windows XP SP3 answers 1411 to both
(shown as INFO there). `test/host/exsxs_hosttest.py`: 208 checks, 0 failures (its stale expectations brought up to
date: window classes are section 3, and the child search path call takes the new process's handle). Lab, the
acceptance machine with the new package: Excel and Publisher start for automation, OFFDOC 37 of 38 (Excel's PDF export
needs a printer, which that run did not install). Lab session 52 (the Explorer lab): VCLSTEST 9/9, VCLSMIX 10/10,
VCLSLAZY 3/3 + 3/3, CC6TEST 7/7, CC5TEST 5/5; folder windows, file lists, Start menu and Quick Launch as Windows 2000
draws them. Upgrade acceptance #117 with the final package: all 79 test programs pass (VCLSTEST 9/9, VCLSMIX 10/10, VCLSLAZY 3/3 and 3/3 among them), all 10 Office applications start, OFFDOC 38 of 38 -- Excel's and Publisher's round trips through automation again --, and its uninstall check is clean ("the machine is as Windows had it"). Lab session 53, the same machine with Office 2010's shell extensions: "My Computer" and a drive's folder window with their toolbar icons, drive and file icons and the animated logo.

### B45. A program run once with Windows XP SP3 did not hand that version to the programs it starts, and the ExSpoof GUI called Adobe Creative Suite 4's installer "no spoofing needed" -- FIXED: Windows XP's compatibility layers and their inheritance through __COMPAT_LAYER (ExCompat, ExSpoof), the GUI's advice and its remember-then-start, 2026-12-25
**Symptom (lab sessions 54 and 55, the Adobe CS4 lab machine).** Given the CS4 disc's `Setup.exe`, ExSpoofGui reported
"a newer Windows (4.0) -- It already targets Windows 2000 or older, so it should run as-is -- no spoofing needed" and
preselected "Windows 2000 (no spoof)": the header's subsystem version 4.0 is Windows NT 4.0 / 95, and the program checks
the version while it runs, which no header shows. Run once as Windows XP SP3 ("Running it now"), the installer stopped
with "Unsupported Configuration -- This software cannot be installed, because it requires Windows XP, service pack 2 or
later": only the first program had been given Windows XP. Remembering `Setup.exe` (an AppCompat entry by name) let the
installation through (session 54: Photoshop CS4 installed).

**What Windows XP does** (Windows XP SP3's kernel32.dll, apphelp.dll and shimeng.dll, reverse engineered with Microsoft's
public symbols; measured with `test/layerinheritancetest.c`). A compatibility mode chosen once travels down a process
tree in the environment variable `__COMPAT_LAYER`:
* kernel32's CreateProcess asks apphelp (`SdbGetMatchingExe`) for the new program's layers with the environment the new
  process will get -- the caller's block, or the caller's own environment when it passes none (`BaseCheckAppcompatCache`
  bypasses its cache whenever that environment holds the variable). Layers come from that variable and from the
  `AppCompatFlags\Layers` store, HKLM and HKCU, keyed by the program's **long** path (`SdbGetPermLayerKeys` ->
  `SdbpGetLongPathName`; a program on a CD-ROM by a signature of the medium).
* The string is read by `SdbParseLayerString`: white space skipped, then every `!`, `#`, space and tab, then layer names
  separated by white space, each looked up by whole name without regard to case (`SdbFindFirstNamedTag`, `_wcsicmp`);
  at most 260 characters. Its flags are read by `SeiCheckLayerEnvVarFlags` from the first character on: `!` -- only the
  layers apply, not the program's own database fixes; `#` -- the layers reach system programs too.
* A process that got layers writes their names back into its own `__COMPAT_LAYER` (`SeiBuildShimRefArray` ->
  `SeiSetLayerEnvVar`: `<flags><name> ...`, a space after each name), so every program it starts inherits them --
  unless the value it inherited starts with `!` or has `!` second.
* A program in the system directory, or directly in the Windows directory (SharedUserData's NtSystemRoot plus `\` and
  `\System32\`, `SeiInitGlobals`), gets no layers at all when its environment holds the variable without `#`, and removes
  the variable (`SeiLayersCheck` -> `SeiClearLayerEnvVar`) -- except the system directory's `cmd.exe`, which keeps it for
  the programs a batch file starts.
* No module in the system directory is hooked (`PatchNewModules` -> `SeiHookImports`, system modules excluded), so a
  program there never sees a version lie, even with `#` or a saved layer -- yet it writes the layer back for its children.
Windows XP SP3 with its WIN2000 layer (which presents 5.0.2195 without a service pack there): LAYERINH 16 of 16, plain
3 of 3, the propagated value reading "Win2000 ".

**Fix, part 1 -- the rules (include/exlayers.h, new).** The version layers (WINXPSP3 / SP2 / SP1 / WINXP, WINSRV03SP1 /
WINSRV03 / WINSRV2003, VISTASP2 / SP1 / VISTARTM / VISTA, WIN2000, NT4SP5) and Windows XP's reading of a layer string, its
flags, the value a layered process writes back, the system-program test and the decision for one process
(`ExLayerDecide`), finding the variable in a Unicode or ANSI environment block (a layer name is ASCII, which every ANSI
code page keeps, so the reading is the same on every Windows 2000 language) and removing it from a Unicode block. Plain
data and arithmetic, shared by ExCompat, ExSpoof and the host test.

**Fix, part 2 -- ExCompat follows them in every process (modules/excompat/excompat.c).** At attach: the inherited
variable (`GetEnvironmentVariableW`), the Layers store by the image's long path (only a path holding a `~` can name a
short component, so only such a path pays for `GetLongPathNameW`), and the image's place (the system directory from
`GetSystemDirectoryW`, the Windows directory from SharedUserData's NtSystemRoot -- whatever the drive and folder are
called on this installation) give Windows XP's decision: the layer's version presented (PEB, XP's VerifyVersionInfo
rules, the launch gate and the CreateProcessW hook, as for an AppCompat entry), the layer written back for the children,
or the variable removed from a system program. The Layers store, read before as a substring search with no inheritance,
is now read as Windows XP reads it. For a child that imports no user32 -- no AppInit DLL reaches it -- the CreateProcessW
hook applies the same rules from the parent while the child is suspended: the child's environment (the caller's block or
the parent's own), its image path (read from its process parameters, which kernel32's BasePushProcessParameters leaves
denormalized until the child's loader runs), its saved layer; it presents the layer's version in the child's PEB and
loads ExCompat into it, or removes the variable from a system program's environment block in place. The hook now also
goes into a process that passes a layer on without being layered itself (`cmd.exe` keeping one).

**Fix, part 3 -- ExSpoof names the layer (modules/exspoof/exspoof.c).** Before it starts its target ExSpoof sets
`__COMPAT_LAYER`, in the environment the target inherits, to the layer naming exactly the version chosen (`WINXPSP3` for
the default) -- or removes it when no layer names that version or the version is the running Windows' own, so the target
sees exactly what it was given.

**Adobe Creative Suite 4's installer needs remembering, as on Windows XP.** The process tree of a one-time run (lab
session 56, a probe listing every process with its parent, PEB version, variable and image path): the disc's `Setup.exe`
(ExSpoof's child, Windows XP SP3) installs a bootstrap package, and the Windows Installer **service** (msiexec.exe, a
child of services.exe) starts the copy it made, `Common Files\Adobe\Installers\<hash>\Setup.exe` -- no environment of
the first program reaches it, on Windows XP no compatibility layer either (there the copy needs none). Its name is the
remembered one, so ExSpoofGui now advises remembering, and offers to start a program it has just remembered:

**Fix, part 4 -- ExSpoofGui (modules/exspoofgui).** The header's version is named as the Windows it is (Windows NT 3.x,
NT 4.0 / 95, 98, Me, 2000, XP, ..., 10 / 11; a number no Windows carried as plain "Windows"); a program whose header asks
for Windows 2000 or older gets "Windows 2000 can start it as is. If it still asks for a newer Windows, choose Windows XP
SP3 and "Remembering it for next time", then press Go." in all fifteen languages (each naming its own labels); after
"Remembered." it asks "Start it now?" (new string, fifteen languages) and a Yes runs it at once; the advice box is two
lines taller.

**Where it differs from Windows XP.** Only version layers exist; other layer names are ignored, as XP ignores a name its
database lacks. With two version layers the first named is applied (the saved one before the inherited one); ExWrapper's
explicit per-program store, its counterpart of XP's per-program database fixes, is not passed on and wins over a layer
for the program itself. WIN2000 presents Windows 2000 SP4 (XP's: no service pack). Only HKLM's Layers store is read, a
program on a CD-ROM by its path. A value longer than 260 characters counts as none. A child without user32 started by a
process ExCompat has not hooked (no layer, no entry) gets an explicit block's layer only through its own children; a
system program without user32 that passes a `#` layer or its saved layer on is not given ExCompat to rewrite it (the
inherited value travels on unchanged). The CreateProcessW hook sees kernel32's CreateProcessW callers
(CreateProcessA goes to CreateProcessInternalW directly): an ANSI caller's user32 children are reached through AppInit.

**Validation.** `test/layerinheritancetest.c` (LAYERINH.EXE, and LAYERCON.EXE without user32): Windows XP SP3 16 of 16 and
3 of 3 (its WIN2000 layer, `/tree 5000 5103 WIN2000`); Windows 2000 with the package, run by ExSpoof as Windows XP SP3,
16 of 16 and 3 of 3 (lab session 55) -- children with the parent's environment, with a Unicode or an ANSI block naming the
layer, the `!` value kept, a block without the variable genuine, the system directory's and the Windows directory's
copies genuine with the variable dropped (by the hook for the one without user32), their children genuine, `#` passing
the layer on in the system directory without a version and applying it directly in the Windows directory, a folder
under the Windows directory layered, `cmd.exe` keeping the variable, a layer saved for a copy's long path, started by its
short path, reaching the copy's child. `test/host/exlayers_hosttest.py`: 209 checks, 0 failures (every reading rule,
every preset of exverpresets.h with a layer that reads back to its version, XP's decision matrix, block search and
removal under AddressSanitizer, double-byte text in other entries). Lab session 57: ExSpoofGui's new advice and
"Remembered ... Start it now?" -- Yes -- the CS4 installer past its system check to its maintenance page; Photoshop CS4
(trial start, a new document, Filter > Render > Clouds), Bridge CS4 (My Computer), the ExtendScript Toolkit (a script run,
BridgeTalk sees Photoshop and Bridge) and Device Central (a device profile) on the upgraded machine, Common Controls 6.0
from WinSxS in each, no Dr. Watson log. Upgrade acceptance #118 with the final package: all 81 test programs pass (LAYERINH
16/16 and 3/3 among them), all 10 Office applications start, OFFDOC 38 of 38 -- Office 2010's setup, started by ExSpoof,
now hands its children the WINXPSP3 layer --, PWRBTN 2/2, and its uninstall check is clean ("the machine is as Windows
had it").

### B46. MSConfig and the games of Windows XP that Windows 2000 does not have -- WORK as they are; the installer sets them up from the user's media (2026-12-26)

**What they are.** The System Configuration Utility (msconfig.exe 5.1.2600.5512), Hearts (mshearts.exe 5.1.2600.0),
Spider Solitaire (spider.exe 5.1.2600.5512) and the five Internet games of "MSN Gaming Zone" (1.2.626.1): Backgammon,
Checkers, Hearts, Reversi and Spades, which share one client, zClientm.exe, and its eight libraries. Windows 2000 has
Solitaire, FreeCell, Minesweeper and Pinball of its own. All of it is on the Windows XP SP3 CD, in `I386`. Where Windows
XP puts it was read from the CD's INFs: pchealth.inf (HC_BIN: `PCHealth\HelpCtr\Binaries`, and App Paths\MSCONFIG.EXE),
layout.inf, games.inf (Hearts and Spider Solitaire: system32 and Help; the shortcuts' `DisplayResource` and `InfoTip`)
and igames.inf (`<Program Files>\MSN Gaming Zone\Windows`, App Paths for each game; its handler zoneoc.dll runs
"zclientm /regserver").

**What they need.** `tools/xp_program_import_audit.py` over the 36 files: not one import missing on Windows 2000 +
ExWrapper; the Internet games are built for Windows NT 4 and import nothing newer. Two things of MSConfig are not in its
imports:
* **The "Tools" page.** MSConfig loads `xpsp3res.dll`, Service Pack 3's resource library, for the page's dialog (18000)
  and texts, and leaves the page out when the library is not there (`GetResModuleHandle`, `CMSConfigApp::InitializePages`)
  -- on Windows 2000 MSConfig had six pages instead of Windows XP SP3's seven until the library was added to the
  payload. The page then asks MSXML (CLSID_DOMDocument) for an optional list of more tools, `mscfgtlc.xml`; a machine
  where that class cannot be created shows an error message first (seen on a lab machine whose registration pointed at
  a folder that was gone; a normal Windows 2000 with Internet Explorer 6 SP1 has msxml3.dll there and shows none). Three
  of the thirteen tools do not exist on Windows 2000 (netsh's "diag gui", wscui.cpl, rstrui.exe).
* **boot.ini.** The program names "c:\boot.ini" -- and replaces it by the value `boot.ini` of its own key,
  `HKLM\SOFTWARE\Microsoft\Shared Tools\MSConfig`, when there is one: for the test whether to show the page
  (`InitializePages`) and for everything the page reads and writes (`CPageBootIni::OnInitDialog`). On a machine that
  starts from another drive (the setup's `BootDir` value; failing that, the fixed drive with boot.ini and ntldr) the
  installer writes that value. Nothing is patched.

**The Internet games' servers.** Each starter (`hrtzzm.exe`, ...) holds its servers' names as a text: "hearts.freegames.zone.com,
freegames.zone.com" and the like; the client connects to TCP port 28805. Microsoft shut the servers down on July 31,
2019. A server of one's own (the open-source ZoneInternetGamesServer listens on that port by default) is reached through
system32\drivers\etc\hosts, README.md, "MSConfig and the games of Windows XP". Without a set-up Internet connection the
client starts Windows' Internet Connection Wizard at the first "Play", as on Windows XP.

**The installer** (Section 10n of exwrapsetup.c, `xpprogs\` on the media, filled by `tools/xp_programs_payload.py` and
`build/xp_programs/`). What InkBall's section did for its five files is now shared by both ("What this section and
Section 10n share", Section 10l): a set of programs with its own entries in the install record, files as shared files
counted in SharedDLLs, the folders created for them, the games' Start menu group by games.inf's localized name, the
shortcuts' names from the programs' own string tables. A shortcut or an App Paths entry of the same name that another
program made is kept. The client registers itself during the setup ("/RegServer"; it needs nothing that waits for the
restart) and unregisters before it goes. Before MSConfig goes, the entry it writes under Run while a changed startup is
in effect ("...\msconfig.exe /auto") is removed with it; what the user turned off stays off.

**Two weaknesses of the installer found on the way, both of B42's kind -- fixed.** (1) New shared files (`xpsys\`,
`tabletpc\`) and the side-by-side store's files were copied with CopyFileW alone, not flushed to the disk; they are
durable copies now. (2) A damaged shared file -- all zeros after a crash -- has no version, so the comparison of
versions called it "the same" and kept it for ever, on every later run of Setup too. `FileIsDamagedCopy` (no
executable image where the source is one; another signature for any other file) has it replaced, and a file ExWrapper
alone holds that is no longer the package's is replaced as well: running Setup again repairs an installation.
(3) The free-space check asked only for the Windows directory's drive and the install directory's two copies; it now
adds up what goes to each drive -- Program Files and Common Files can be elsewhere --, and the first page shows it.

**Validation.** `test/xpprogramstest.c` (XPPROGT.EXE, in the acceptance run): the files, the App Paths names, the seven
shortcuts (target, tip, working folder), the registered client, then every program started: MSConfig's seven pages
with their lists (boot.ini's lines, the services, 13 tools), Hearts and Spider Solitaire dealing their cards, each
Internet game's start window with its buttons, each program ending when closed. 46 of 46 on a clean Windows 2000 SP4 +
Rollup 1 + Internet Explorer 6 SP1 after a first installation, and with Program Files at `E:\Programme`. By hand:
MSConfig's boot path check, advanced options and Help, a startup item turned off, the restart and MSConfig's reminder at
the logon; a hand of Hearts, a deal of Spider Solitaire. Setup refuses, naming the drive, with Program Files on a full
second drive (exit code 8), and installs with 298 MB free there ("needs 123 MB on C:\", "46 MB on E:\"). Five installed
files overwritten with zeros (spider.exe, spider.chm, hrtz.dll, credui.dll, wmvcore.dll): Setup run again repairs all
five. Uninstall with MSConfig's selective startup in effect: no file, folder, shortcut, App Paths entry, class or Run
entry left, Windows 2000's own four games as they were.

**Cosmetic.** The help files of MSConfig, Hearts and Spider Solitaire show an empty place for a 33 x 29 Windows XP flag:
they take it from Windows XP's `ntdef.chm`. Windows 2000 has a file of that name with other contents, which is not
replaced.

## C. Implementable, but data- or UI-heavy (scheduled after the pure functions)

Not blocked on a missing primitive, just larger:
- **NLS/Geo tables** — DONE (2026-12-21, see E): `kernel32` GetGeoInfoA/W, EnumSystemGeoID,
  GetUserGeoID, SetUserGeoID are Windows XP SP3's code over Windows XP SP3's geo.nls table. Still
  OPEN: GEO_FRIENDLYNAME and GEO_OFFICIALNAME, the nations' names in the system's language, which
  Windows XP keeps as string resources of its own kernel32.dll -- translated into every language of
  Windows XP; Windows 2000's kernel32 has none of them, and they must not be invented.
- **Shell UI dialogs** — `shell32` PickIconDlg, RestartDialog, SHObjectProperties,
  etc. (need shell UI).

---

## Candidates that turned out to be user-mode-implementable (moved OUT of this list)

On review these need no new foundation and will be implemented with the easy set:
`ntdll` NtResumeProcess / NtSuspendProcess (enumerate threads + NtSuspend/ResumeThread; since
2026-12-15 Windows XP's exact services -- the handle's PROCESS_SUSPEND_RESUME, the ending-process
refusal, every thread's own result ignored -- forwarded by the augmented ntdll for Chrome 49's
crash handler: `exntdll_suspendprocess.c`),
LdrAddRefDll (LoadLibrary refcount), LdrEnumerateLoadedModules / LdrGetDllHandleEx
(walk the PEB loader data), LdrFindResourceEx_U (resource directory walk),
RtlComputeCrc32 (pure algorithm), RtlCaptureContext / RtlCaptureStackBackTrace
(a short assembly stub).

## E. Implemented, not yet exported by their system DLL -- the counted inventory (2026-12-16)

`tools/function_inventory.py` now counts, from what the installer package ships, every
export of every module and how programs reach it (README.md, "How many functions, and
which"; FUNCTIONS.md marks each export). It found that the old totals counted module
exports, and that a module export is a function programs have only when its system DLL
exports it: the recipe adds forwarders as programs need them (Office, Steam, Chrome, the
Windows Installer...), and 194 functions the modules implement are not exported by their
system DLL yet -- most of them Windows XP ntdll's Rtl* families (activation contexts,
SLists, AVL tables, memory streams, vectored exception handlers: 87), kernel32's (36:
CheckNameLegalDOS8Dot3, DebugBreakProcess, Encode/DecodeSystemPointer,
the NUMA, LZ and firmware-variable functions, ...), setupapi's pSetup helpers (27),
msvcrt's (14) and advapi32's (17). Two are left out on purpose: kernel32's
FindActCtxSectionStringA/W (the Visual C++ 2005/2008 runtimes would refuse to load from
system32 -- tools/augment_sysrepl_office.py). Publishing the others is the next step for
"every XP-era program": each through the recipe, with the test that the system DLL's export
gives XP's answer, the same way every published function was brought in. 89 more module
exports are superseded -- the system DLL now serves the function itself (Windows XP's name
on its own export, a routine inside it, or Windows 2000's own export) -- and are kept only
for what imports the module directly.

### E1. kernel32's set published, each function brought to Windows XP SP3's own code (2026-12-21)
Before kernel32 exported them, every one of its 33 functions was compared with Windows XP SP3's code
(kernel32 5.1.2600.5512 and ntdll, from their symbols) and, where ExKernel's did something else, written
again as XP's. Now the augmented kernel32 exports them all, with EnumSystemGeoID, which ExKernel did not
have (34 new exports, forwarders 950-983 in the recipe); GetGeoInfoW / A, GetUserGeoID and
GetNumaHighestNodeNumber, exported before, were brought to XP's code with them. ExKernel's count of
implemented-but-unexported functions is now 2 (FindActCtxSectionStringA/W, left out on purpose). In all, 154 functions remain implemented but unexported (ExNtdll 80, setupapi's ExSetup 27,
ExAdvapi 17, ExMsvcrt 14, ExGdi 7, ExKernel 2, ExMsi 2, ExUser 2, ExComctl, ExConsrv and ExShell 1
each).

- **DebugBreakProcess** -- was a CreateRemoteThread of the target's own DebugBreak, which, with no
  debugger attached, killed the process with an unhandled breakpoint. Now XP's (A2).
- **CheckNameLegalDOS8Dot3W / A** -- XP's (7C861719 / 7C861959): a NULL name or result, a NULL OEM buffer
  with a size, or a size above 0xFFFF, ERROR_INVALID_PARAMETER; an OEM buffer too small for the short
  name, ERROR_INSUFFICIENT_BUFFER; the A form converted as every file function converts (ANSI or OEM,
  as SetFileApisToOEM chose; too long ERROR_FILENAME_EXCED_RANGE, as XP's
  Basep8BitStringToStaticUnicodeString); ntdll's RtlIsNameLegalDOS8Dot3 decides, in the machine's OEM
  code page -- the file systems' rule on every localized Windows 2000.
- **GetCPFileNameFromRegistry** -- XP's (7C8384F3: the machine's
  `\Registry\Machine\System\CurrentControlSet\Control\Nls\Codepage` key, opened once and kept,
  ERROR_BADDB when it cannot be opened, an empty value FALSE), with Windows Vista's bounded copy
  (77E46F05, StringCchCopyW: FALSE when the name does not fit) instead of XP's unbounded one.
- **GetSystemRegistryQuota** -- XP's single call (NtQuerySystemInformation class 37 with no return
  length).
- **Get/SetFirmwareEnvironmentVariableW / A** -- XP's over ntdll's new Nt*SystemEnvironmentValueEx (A4).
- **The NUMA functions** -- XP's over the new kernel classes (A18). NumaVirtualQueryNode (7C860FDA) was
  compared and kept: it answers as XP's (the working set walked, the pages sorted, the node in bits
  9-11).
- **EncodeSystemPointer / DecodeSystemPointer / RestoreLastError** -- forwarded to ntdll as XP's
  kernel32 forwards them (RtlEncodeSystemPointer, RtlDecodeSystemPointer, RtlRestoreLastWin32Error,
  which the augmented ntdll now exports); EncodePointer / DecodePointer forward on to ntdll's, so one
  process has one pointer cookie whichever DLL a program asks (ExKernel's own pointer encoding is
  gone).
- **GetGeoInfoW / A, GetUserGeoID, SetUserGeoID, EnumSystemGeoID** -- ExKernel's table of nations was
  WRONG from GeoId 127 on (the ISO codes shifted by one row: Korea answered KW, Kenya KG) and its
  GEO_ISO_UN_NUMBER was 10, which is GEO_TIMEZONES. Now the table is Windows XP SP3's geo.nls itself
  (`exkernel_geo_data.c`, generated by `tools/gen_exkernel_geo.py` from the user's own copy of the
  file: 261 locations -- 260 nations and XP's GeoId 0 entry -- with latitude, longitude and ISO
  codes, and 322 LCID records), and the functions are XP's code: GetGeoInfoW (7C879867) for
  GEO_NATION, GEO_LATITUDE, GEO_LONGITUDE, GEO_ISO2, GEO_ISO3, GEO_RFC1766 and GEO_LCID (the LANGID
  checks as XP makes them), GEO_TIMEZONES and GEO_OFFICIALLANGUAGES answered as XP answers them (no
  value, no error), and every later type -- Vista's GEO_ISO_UN_NUMBER, GEO_PARENT... --
  ERROR_INVALID_FLAGS, as on XP; GetUserGeoID (7C8379A6) and SetUserGeoID
  (7C879C7C) over HKEY_CURRENT_USER\Control Panel\International\Geo, read and written as XP does
  (RtlOpenCurrentUser, ERROR_BADDB); EnumSystemGeoID (7C879BF9) in XP's order. (Windows 2000's setup
  and Regional Options have no location, so until a program calls SetUserGeoID, GetUserGeoID answers
  GEOID_NOT_AVAILABLE -- Windows XP's answer for a user without the value; Windows XP's setup writes
  it.) GEO_FRIENDLYNAME and
  GEO_OFFICIALNAME are OPEN: XP reads them from its own kernel32.dll's translated string resources,
  which no Windows 2000 file holds; they answer ERROR_INVALID_PARAMETER until the names can come from
  a source in the system's own language.
- **The LZ family** (CopyLZFile, GetExpandedNameA/W, LZClose, LZCloseFile, LZCopy, LZCreateFileW,
  LZDone, LZInit, LZOpenFileA/W, LZRead, LZSeek, LZStart) -- Windows XP moved the LZ code into kernel32
  and made lz32.dll forward to it, so an LZ handle is one table whichever name a program calls.
  Windows 2000's own lz32.dll holds the same code; the augmented kernel32 forwards the fourteen names
  to it ("LZ32.<name>"), which keeps that one table. The difference that remains: a program calling
  kernel32's LZ names on Windows 2000 loads lz32.dll and, with it, user32.dll (Windows 2000's lz32
  imports IsCharLowerA, IsCharUpperA and CharNextA).

**Validation.** `test/xpkernel32test.c` (XPK32T.EXE, every function through kernel32's and ntdll's
exports, on the console and COM1): Windows XP SP3 on the reference machine -- RESULT pass=161 fail=0;
Windows 2000 SP4 with Update Rollup 1 and ExWrapper, after an upgrade through ExWrapperSetup, on one
processor and on two -- the same 161 answers; and in upgrade acceptance run #79 on the Office master,
where XPK32T.EXE is now part of the suite (every other test and all ten Office applications as before,
the uninstall check after it clean). The host tests of the routines and the augmentation
(sysdll_routines 2,445 checks, exaugment 2,223, excore_ntroutine 2,594, the ExNtdll and ExNtos suites)
pass unchanged.

### E2. advapi32, gdi32 and shell32: the second round, each function brought to Windows XP SP3's code (2026-12-21)
The functions the modules implemented for advapi32 (17), msvcrt (14), user32 (2), gdi32 (7) and shell32 (1)
were compared with Windows XP SP3's code (advapi32, msvcrt, user32 and gdi32 5.1.2600.5512 read with their
symbols from Microsoft's symbol server; shell32 by its exports). 17 are now Windows XP's and exported, 137
functions in all remain implemented but unexported (ExNtdll 80, ExSetup 27, ExMsvcrt 14, ExGdi 6, ExAdvapi 2,
ExKernel 2, ExMsi 2, ExUser 2, ExComctl 1, ExConsrv 1).

**Published** (forwarders added by `tools/augment_sysrepl_office.py`; `test/xpexports2test.c`, XPEXP2T.EXE):
- **MD4Init / MD4Update / MD4Final, MD5Init / MD5Update / MD5Final, A_SHAInit / A_SHAUpdate / A_SHAFinal**
  (`exadvapi.c`). The digests were right; the contexts were not Windows XP's, and a program sees the
  context -- it allocates it, may copy it in the middle of a hash, or reuse it after Final. Windows XP's
  (77DD875B.., 77DE7058.., 77DFB14D..): MD4_CTX holds the state FIRST and its bit count after it (MD5_CTX the
  other way round; ExAdvapi had MD4's as MD5's); MD5Final and MD4Final clear the 64-byte block at the end;
  A_SHA_CTX counts BYTES (high word at 2Ch, low at 30h), and A_SHAFinal clears the block and calls A_SHAInit,
  so the context is ready for the next message; the first 24 bytes of A_SHA_CTX are never touched. And the
  three share one update loop: a partly filled block is completed and hashed, then whole blocks are hashed
  straight from the caller's buffer when it is DWORD-aligned, or copied into the context's block and hashed
  there when it is not -- so what the block holds after an update depends on the buffer's alignment. All of
  it is ported; `test/host/exadvapi_hash_hosttest.py` runs Windows XP SP3's advapi32 and the shipped
  ExAdvapi.dll side by side in the CPU emulator over messages of every length from 0 to 200 bytes and
  longer ones, cut into random pieces from aligned and misaligned buffers, an update and a second Final
  after Final: every context byte after every step identical (5,725 checks; 1,513 checks / 618 failures
  against the old code, which the test was first run on).
- **RegSaveKeyExW / RegSaveKeyExA** (`exadvapi_savekey.c`). ExAdvapi's ignored the format. Windows XP's
  (advapi32 77E3601E, 77E35F29, LocalBaseRegSaveKeyEx 77E3C6F3; ntoskrnl NtSaveKeyEx 00577E7D, CmDumpKey
  0057E625): HKEY_PERFORMANCE_DATA refused first, the file CREATED (it stays when the save then fails), a
  merged HKEY_CLASSES_ROOT view refused with ERROR_INVALID_PARAMETER, then the kernel: SeBackupPrivilege,
  the format (1, 2 or 4), and for REG_NO_COMPRESSION the master hive (ERROR_ACCESS_DENIED) and keys that are
  not the root of their hive (ERROR_INVALID_PARAMETER). On Windows 2000: REG_STANDARD_FORMAT and
  REG_LATEST_FORMAT go through Windows 2000's own RegSaveKey (the same client and file creation, NtSaveKey:
  hive version 1.3 -- Windows XP writes REG_LATEST_FORMAT as 1.5, which Windows 2000's kernel can neither write
  nor load); the merged class key, REG_NO_COMPRESSION and every other format follow Windows XP's path with
  the kernel's checks made in its order (the key's full name, read from the key, against the kernel's own
  hive list for the root / master-hive test), and a hive root is then saved with NtSaveKey -- compacted, the
  same keys and values (Windows 2000 has no uncompressed save). A key of another machine goes to its server
  through Windows 2000's remote call (BaseRegSaveKey); a format XP's server would refuse is refused here.
- **IsTokenUntrusted** (`exadvapi_tokentrust.c`, compared with 77E1EC76: the same self-access check, the
  same descriptor, mapping and access) and **CreateCodeAuthzLevel / CloseCodeAuthzLevel /
  GetInformationCodeAuthzLevelW** -- Windows XP's second names of SaferCreateLevel / SaferCloseLevel /
  SaferGetLevelInformation, the same functions at one address (77E1E99D, 77DDAF88, 77DEFCD0), as ExAdvapi
  already had them.
- **SHTestTokenMembership** (`exshell.c`, compared with shell32 7CA0555F: the BUILTIN SID of the RID,
  CheckTokenMembership, FALSE when it fails), exported by name -- Windows XP's ordinal 245 is another function
  in Windows 2000's shell32.
- **GdiGetBitmapBitsSize** (`exgdi.c`). ExGdi's had its own rules (no BITMAPCOREHEADER,
  biSizeImage only when non-zero, a zero plane count taken as one, unsigned arithmetic). Windows XP's
  (77F3D0C9): a core header computed from its WORD fields; for an info header, biSizeImage whatever it holds
  unless the compression is BI_RGB, BI_BITFIELDS or 10; otherwise bit count * planes * width rounded up to 32
  bits, divided by 8 with a SIGNED division, times |height|, every product wrapping at 32 bits. Ported;
  `test/host/exgdi_bitssize_hosttest.py`, 51,160 checks identical to XP's gdi32 in the CPU emulator.

**Validation.** XPEXP2T.EXE: Windows XP SP3 on the reference machine RESULT pass=60 fail=0 (REG_LATEST_FORMAT
hive version 1.5, the user's hive uncompressed 446,464 bytes); Windows 2000 SP4 with Update Rollup 1 and
ExWrapper after an upgrade through ExWrapperSetup, one processor and two -- the same 60 answers (the hive
version 1.3 and a compacted file reported as INFO). Part of the acceptance suite: upgrade acceptance run #80
passed every test (all ten Office applications, OFFDOC 38 of 38), the uninstall check after it clean.

**Not published, and why (OPEN):**
- **msvcrt (14): _snscanf, _snwscanf, _cwscanf, _cgetws, _getwch, _getwche, _ungetwch, _putwch, _cputws,
  _cwprintf, __crtCompareStringW, __crtGetStringTypeW, __crtLCMapStringW, _set_SSE2_enable.** (The first
  thirteen are now Windows XP's code and published: E3.) The scanning
  and printing ones ran ExWrapper's own engines (ExMsvcrtScanCore, ExCoreFormatW: B10), not msvcrt's _input /
  _woutput, so field edge cases (scansets, floating point, widths) were not guaranteed to be XP's.
  _set_SSE2_enable: Windows XP's (77C50285) sets __use_sse2_mathfcns to
  `flag ? __sse2_available : 0` and returns it, and eight of XP's math routines (ceil, floor, modf, atan, exp,
  log, log10, pow and their _CI forms, msvcrt 77C502F0..77C51ED9) then take SSE2 paths; Windows 2000's msvcrt
  has none of them, so the function cannot answer 1 honestly until those routines are ported -- and
  ExMsvcrt's current one (which remembers the flag and returns the previous value) is not XP's. **DONE since
  (E4): the routines are ported and _set_SSE2_enable is Windows XP's, published.**
- **user32: BroadcastSystemMessageExA / W.** Windows XP's return the window and desktop that denied a
  BSF_QUERY broadcast in BSMINFO and know BSF_RETURNHDESK and BSF_LUID -- win32k's broadcast does it; ExUser's
  ignore BSMINFO. Read with both systems' symbols (2026-12-22): Windows 2000's BroadcastSystemMessageWorker
  (user32 77E2D081) hands win32k an 8-byte record (recipients, flags; flags above 0x1FF refused), Windows XP's
  (7E41E533) a 20-byte one with the LUID going in and the window and desktop coming back (flags up to 0x7FF) --
  the denier is known only inside win32k's broadcast loop, so XP's answer needs Windows 2000's win32k broadcast
  extended. Among Windows XP's own files only umpnpmgr.dll (its Plug and Play service) imports the W form.
- **gdi32: Get / Set / ClearBitmapAttributes, Get / Set / ClearBrushAttributes.** Windows XP's
  SetBitmapAttributes(hbm, SC_BITMAP_STOCK) makes the object a stock object in win32k and returns the new
  handle; ExGdi's keep a flag word per handle in a table and return DWORDs -- not XP's, never to be
  published as they are. XP's answer is win32k's (GreMakeBitmapStock: the handle-table entry's uniqueness and
  owner changed, the old handle invalid); among Windows XP's own files only its uxtheme.dll imports one of them
  (ClearBitmapAttributes, for the visual-style engine's cached bitmaps -- ExUxTheme draws the classic style and
  needs none).
- **advapi32: LogonUserExW / LogonUserExA -- DONE since (B25):** Windows XP's LogonUserCommonW / L32pLogonUser
  ported and published.
- comctl32's GetWindowSubclass is in comctl32 version 6 only (Windows XP's system32 comctl32 5.82 does not
  export it): not a gap of Windows XP's system DLLs.

### E3. msvcrt and ntdll: the third round -- Windows XP SP3's own code, and what .NET Framework 3.0 imports from ntdll (2026-12-21)
Thirteen of E2's fourteen msvcrt functions were ported from Windows XP SP3's msvcrt (5.1.2600.5512, read with its
symbols) and published. ntdll's SList names and Windows XP's filtered debug output -- which .NET Framework 3.0's
WPF (milcore.dll, wpfgfx_v0300.dll, PresentationNative_v0300.dll) and the Windows Imaging Component
(windowscodecs.dll) import from ntdll, so neither could load on Windows 2000 -- were brought in as XP's code and
published too, the kernel's half of the debug filter in ExNtos.sys. 117 functions remain implemented but
unexported (ExNtdll 73, ExSetup 27, ExGdi 6, ExAdvapi 2, ExKernel 2, ExMsi 2, ExUser 2, ExMsvcrt 1, ExComctl 1,
ExConsrv 1); 917 functions are reached by programs in all (README.md, "How many functions, and which").

**msvcrt (13)** -- forwarders 13 more in the augmented msvcrt.dll:
- **_snscanf / _snwscanf / _cwscanf** (`modules/exmsvcrt/exmsvcrt_input.c`). Windows XP's formatted-input
  engines, ported whole: `_input` (77C43C8F) for a narrow string, `_winput` (77C44ACD) for a wide one, the
  console engine (77C3DBC3) for _cwscanf; _snscanf (77C3FAD4) reads at most `count` bytes, _snwscanf (77C3FB0C)
  `count` characters, _cwscanf (77C3E94F) takes no lock, as XP's. Every conversion (d i u o x X c C s S [ e E f g
  G p n), widths, `*`, the h / l / L / I64 sizes, the scanset table (8 KB for a wide one), the digits and the
  decimal point of the C runtime's locale, and XP's own rules where a textbook scanf differs: the wide engines
  never answer EOF (XP compares the zero-extended character with -1), any size letter but none takes a double,
  %I64n stores 0, a failed wctomb in a narrow field steps back. Floating-point fields are converted by
  Windows 2000 msvcrt's own code -- `_atodbl` for a double, its own scanf for a float -- the same conversion
  routines XP's _fassign (77C4C171) reaches through _cfltcvt_tab. White space in a wide field is XP's table:
  Windows 2000 msvcrt's `_pwctype` is older than XP's (181 entries differ -- the no-break space A0h, Latin-1
  letters, the C1 controls), so the engine classifies with XP's rule (9..13, 20h, A0h below 100h, iswctype
  above). One deviation, on purpose: a scanset with no closing bracket ends the scan where XP's reads on past
  the format's end.
- **_putwch, _cputws, _cwprintf, _getwch, _getwche, _ungetwch, _cgetws** (`exmsvcrt_conio.c`, rewritten as
  XP's). _putwch (77C2D29D): CONOUT$ opened once and kept, WriteConsoleW; where the console has no wide
  output (Windows 95's), WideCharToMultiByte in the console's output code page and _putch. _getwch (77C2EB0A):
  CONIN$, raw mode for the read, ReadConsoleInputW, key-up and non-key events skipped, the extended keys
  translated by XP's tables (EnhancedKeys, 12 entries; NormalKeys, 89 -- F1 gives 0 then 59, an arrow E0h
  then its code); the Windows 95 path ReadConsoleInputA and the console's input code page. _getwche echoes,
  except a character _ungetwch pushed back; _ungetwch keeps the low byte, as XP's; _cgetws (77C2CB91): line
  mode, XP's CR / LF stripping, the Windows 95 path with its 64-byte buffer and leftover flags; _cwprintf:
  formatted by Windows 2000 msvcrt's own `_vsnwprintf` and written character by character, -1 at the first
  failure. The console lock is Windows 2000 msvcrt's own (its lock 8; XP's is 3), so ExWrapper's console
  functions and msvcrt's exclude each other.
- **__crtCompareStringW, __crtGetStringTypeW, __crtLCMapStringW** (`exmsvcrt_locale.c`). XP's (77C34157,
  77C344E3, 77C34AE6): the first call probes whether the wide API works and remembers the answer; positive
  counts cut at the terminating NUL; CompareString's empty-string shortcut (2 / 1 / 3); the narrow path in the
  caller's code page or, when that is 0, the C runtime's, replaced by the locale's own ANSI code page
  (GetLocaleInfoA LOCALE_IDEFAULTANSICODEPAGE) when they differ -- so the wrappers convert in the right code
  page on every localized Windows 2000; GetStringType's guard words around the result.
- **_set_SSE2_enable -- DONE since (E4):** Windows XP's eight SSE2 math routines ported, the function published.

**ntdll: the lock-free SList (7)** (`modules/exntdll/exntdll.c`). Windows XP's code: RtlInitializeSListHead
(7C934F93), the push (7C902AB0), the pop (7C902A8C), the flush (7C902A6C), RtlInterlockedPushListSList
(7C902AD0, exported as XP exports it: the fastcall routine itself), RtlFirstEntrySList (7C902AF8),
RtlQueryDepthSList (7C933CF0) and the stdcall RtlInterlockedPushEntrySList / RtlInterlockedPopEntrySList
(7C933C83) / RtlInterlockedFlushSList (7C962EB5). XP's header -- Next, then the depth (WORD at 4) and the
sequence (WORD at 6) -- changed by one cmpxchg8b each: a push adds one to both, a push of a list adds its count
to the depth and one to the sequence, a pop takes one from the depth, a flush clears Next and the depth. A pop
reads the first entry's Next while another thread may pop and free that entry: XP resumes the pop when that
read faults (ExpInterlockedPopEntrySListFault / Resume); ExNtdll's pop does the same through an exception
handler around it. kernel32's InterlockedPushEntrySList / Pop / Flush / QueryDepthSList (ExKernel) call this
code, so a list is one list whichever DLL a program uses -- before, ExNtdll and ExKernel each guarded the lists
with a spin lock of its own (two locks for the same list: a push through kernel32 and a pop through ntdll were
not serialized), and neither lock backed off (see "Start-up and logon timing" below).

**ntdll: Windows XP's filtered debug output (9)** -- DbgPrintEx, vDbgPrintEx, vDbgPrintExWithPrefix,
DbgQueryDebugFilterState, DbgSetDebugFilterState, NtQueryDebugFilterState, NtSetDebugFilterState and the two
Zw names (`modules/exntdll/exntdll_dbgprint.c`, `modules/exntos/exntos_debugfilter.c`). Windows XP's kernel keeps
a debug-print filter: a mask for each of its 95 components (KdComponentTable, Kd_SYSTEM_Mask ..
Kd_ENDOFTABLE_Mask) and Kd_WIN2000_Mask, which every component shares, loaded at boot from
`HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\Debug Print Filter` (WIN2000 = 1 -- the error level
for everyone -- when its value is missing, every component 0). NtQueryDebugFilterState (ntoskrnl 00420E4D): a
Level above 31 is itself the bit mask, otherwise 1 << Level; TRUE when the WIN2000 mask or the component's has
the bit; ComponentId -1 asks the WIN2000 mask; past the table STATUS_INVALID_PARAMETER_1.
NtSetDebugFilterState (00585DEC): SeDebugPrivilege first (STATUS_ACCESS_DENIED), then the bit set or cleared.
Windows 2000's kernel has no filter: ExNtos.sys keeps XP's -- the same table, loaded from the same values under
XP's 95 value names when it starts -- and answers the two services through `\Device\ExNtos` (requests
0x00222008 / 0x0022200C, the privilege checked in the caller's own context), so every process sees one filter
and a change holds for all of them, as on XP. Without the driver (safe mode, an incomplete installation)
ExNtdll answers from its own copy of the masks, read from the same values, with the same privilege check.
vDbgPrintExWithPrefix is XP's (7C91EA5B): unless ComponentId is -1 the filter decides (0 for a filtered
message); the TEB's InDbgPrint byte (+F74h, the one Windows 2000's DbgPrint uses) stops recursion; the prefix
and the message are formatted into 512 bytes with _vsnprintf under an exception handler (the exception's code is
the answer), a message that does not fit ends in a line feed at the 512th byte; with a user-mode debugger
attached the text goes to it as DBG_PRINTEXCEPTION_C, as OutputDebugString's does, otherwise to the kernel
debugger with the DebugService request Windows 2000's DbgPrint makes (int 2Dh, BREAKPOINT_PRINT, with the
component and level), STATUS_BREAKPOINT from it breaking in with DbgBreakPointWithStatus.

**Validation.** Host: `test/host/exmsvcrt_xpcode_hosttest.py` runs Windows XP SP3's msvcrt, Windows 2000's msvcrt
and the shipped ExMsvcrt.dll in one CPU emulator -- random formats and inputs for the three scanners, scripted
keyboards for the console functions (extended keys, Windows 95-style consoles, every _cgetws buffer size,
_cwscanf, _cwprintf with %n), the __crt* wrappers over a simulated NLS in a wide and a narrow world: 35,109
checks, every answer, buffer byte and console call XP's (two differences found on the way and fixed: the wide
engine's EOF and the no-break space). On target: `test/xpmsvcrt3test.c` (XPMSV3T.EXE: forty _snscanf /
_snwscanf cases with every result and buffer byte hashed -- the expected values computed from XP's msvcrt in the
emulator --, the __crt* wrappers, and the console functions on the program's own console through
WriteConsoleInputW / ReadConsoleOutputCharacterW) and `test/xpntdll3test.c` (XPNTD3T.EXE: every SList answer
and all eight header bytes after each step, kernel32's push with ntdll's pop on one list, four threads pushing
and popping 50,000 times each with nothing lost or doubled; the default filter -- levels 0..3, a Level above 31,
ComponentId -1, the last component and one past the table --, a change without and with SeDebugPrivilege,
DbgPrintEx's answers). Windows XP SP3 on the reference machine: XPMSV3 57 of 57, XPNTD3 26 of 26. Both are part
of the acceptance suite (GOFFAES3.BAT).

### E4. msvcrt: _set_SSE2_enable and Windows XP's SSE2 math routines (2026-12-22)
The last of E2's msvcrt functions. Windows XP SP3's msvcrt.dll (7.0.2600.5512, read with its symbols) has two
implementations of ceil, floor, modf, atan, exp, log, log10 and pow: the x87 routines every msvcrt has and SSE2
ones (__ceil_pentium4 77C502F0 ... __pow_pentium4 77C51ED9, about 1,400 instructions with their tables). Each of
the thirteen exports -- the eight names and _CIatan, _CIexp, _CIlog, _CIlog10, _CIpow, whose arguments are on the
x87 stack -- is a small dispatcher (_ceil 77C502B0, _CIatan 77C4CC40, ...) that runs the SSE2 routine only when
`__use_sse2_mathfcns` is set, MXCSR masks every SSE exception (MXCSR & 0x1F80 == 0x1F80) and the x87 control word
masks every x87 exception (CW & 0x7F == 0x7F, bit 6 included), and the x87 routine otherwise. XP's start-up only
records whether SSE2 runs (___sse2_available_init 77C5022A: CPUID function 1, EDX bit 26, and MOVAPD executed
under an exception handler); a program turns the routines on with `_set_SSE2_enable(1)` (77C50285), which answers
the new setting. Special cases go to `__libm_error_support` (77C54A65): a struct _exception for the program's
_matherr, errno (EDOM / ERANGE) when _matherr declines, the result _matherr leaves.

**What ExWrapper does** (`modules/exmsvcrt/exmsvcrt_sse2math.c` and `.S`, the first module source in assembly; the
build assembles a module's *.S files):
- the augmented msvcrt.dll repoints the thirteen math exports and `__setusermatherr` at ExMsvcrt
  (`MSVCRT_REDIRECTS`, the originals at ordinals 1100..1113) and exports `_set_SSE2_enable` from it;
- the dispatchers are XP's, with Windows 2000's own routine where XP has its x87 one: a program that never calls
  _set_SSE2_enable runs exactly the code it always ran on Windows 2000 (three instructions more);
- the SSE2 routines are Windows XP's, instruction for instruction (each label carries the address of XP's
  instruction it stands for), with their constants and tables -- the polynomial coefficients, 2^(j/64) and
  2^(j/128), log(1/r_j), log10(1/r_j), the three reciprocal stages of pow and atan's 257-entry table -- named and
  described; the routines that raise exceptions on purpose (1/0 for log(0), 0/0 for log(-1), a tiny constant
  squared on the x87 unit for atan's tiny arguments, exp's two-step x87 scaling at 64-bit precision) do so as XP's;
- `_set_SSE2_enable` and the SSE2 detection are XP's; `__libm_error_support` is XP's in C
  (`ExMsvcrtLibmErrorSupport`: XP's table of 24 codes -- type, function name, errno, whether the proposed result
  becomes the argument first --, the doubles copied through the x87 unit as XP's code copies them, so a
  signalling NaN comes back quiet); errno is the program's (Windows 2000 msvcrt's `_errno`) and the _matherr is
  the one the program registered through `__setusermatherr`, which ExMsvcrt records and hands on to Windows
  2000's own (whose x87 routines report to it as before).

Because nearly every program's start-up code calls `__setusermatherr` (winlogon.exe and services.exe among
them), ExMsvcrt.dll is now loaded into most processes. Its start is therefore light and cannot fail: the SSE2
check, fourteen ordinal lookups and nothing else -- the TLS slot of the wide `_wcserror` buffers, which it
allocated in every process before, is now taken by the first thread that asks for an error text.

**Validation.** Host: `test/host/exmsvcrt_sse2math_hosttest.py` runs Windows XP SP3's msvcrt, Windows 2000's
msvcrt and the shipped ExMsvcrt.dll in one CPU emulator: every routine and every _CI form through its exported
dispatcher, the SSE2 routines on, over every class of double (zeros, subnormals, normals across the whole
exponent range, integers and halves, each routine's edges, infinities, quiet and signalling NaNs with payloads)
and random bit patterns, pow over special and random pairs; with no _matherr, one that declines, one that claims
and one that changes the result; under all four rounding modes. Compared: all 80 bits of st(0), the x87 status
word, MXCSR's flags, modf's integer part, errno and every _matherr call bit for bit -- 798,204 checks, no
difference (40,000 random arguments; the default run, 3,000, takes ten seconds). Also: _set_SSE2_enable's answers, Windows 2000's own routine with the routines off and with an
exception unmasked in MXCSR or the x87 control word, and a Pentium III (no SSE2): 0 and the x87 routines.
On target: `test/sse2mathtest.c` (SSE2MATH.EXE): a hundred arguments, modf's integer part, _CIpow / _CIexp, sixteen
special cases with errno and the struct _exception _matherr receives, a claiming _matherr, an unmasked exception --
the expected values Windows XP SP3's msvcrt's answers from the emulator. Windows XP SP3 on the reference machine
(QEMU, Core 2): 185 of 185. One thing the run showed: QEMU's emulated x87 unit returns the control word's
reserved bit 6 as stored (a thread starts with 0x023F there) where a real processor always reads it as 1
(0x027F), so under QEMU Windows XP's own dispatchers take the x87 routines; the test loads 0x027F first.
Windows 2000 with ExWrapper on a Core 2 (acceptance run #90, `EXW_CPU=Conroe`): 185 of 185, the same answers -- the
SSE2 routines Windows XP's dispatchers choose, through the augmented msvcrt; and on the Pentium III of the other
acceptance runs the x87 routines, as Windows XP's msvcrt there.

### E5. WPF on Windows 2000: the service accounts by name, Windows XP's per-user system parameters, Windows XP's Text Services Framework (2026-12-22)
With .NET Framework 3.0 and 4.0 installed by their own setups (below), every console and Windows Forms check passed
but no WPF window could be shown. Three pieces of Windows XP were missing underneath, each found with the debugger
on the lab machine and Windows XP SP3's binaries read with their symbols; with the three, NETWPF passes on the 3.0
and on the 4.0 runtime (3 of 3 each: layout, composition, RenderTargetBitmap).

**1. The service accounts by name** (`modules/exadvapi/exadvapi_sid.c`). WPF 4 stopped with COMException
0x80070534 ("No mapping between account names and security IDs was done") in MediaSystem.ConnectTransport:
wpfgfx_v0400's glyph cache asks its DirectWrite (wpftxt_v0400.dll) for a shared factory, whose font cache client
binds to the WPF font cache service over ncalrpc with mutual authentication, naming the server's account:
`RpcBindingSetAuthInfoExW(binding, L"LocalService", RPC_C_AUTHN_LEVEL_PKT_PRIVACY, RPC_C_AUTHN_WINNT, NULL, 0,
{1, MUTUAL_AUTH, DYNAMIC, IDENTIFY})`. Windows 2000's RPC runtime does what Windows XP's does with such a binding
when it connects (rpcrt4 77D42723 / XP 77E8FCBE): `LookupAccountNameW(NULL, name)` for the SID the kernel must find
in the server's token, then NtSecureConnectPort with it as RequiredServerSid. Windows XP's LSA resolves the name --
its hard-coded list (lsasrv!LsapHardcodedNameLookupList: "LocalService", "NetworkService", "SYSTEM", checked by
LsapDbLookupIndexWellKnownName before the well-known SID table, which holds the display names "LOCAL SERVICE" /
"NETWORK SERVICE") -- and Windows 2000's knows neither. ExAdvapi had the answers since the service accounts came
(above) but only its own exports gave them; the augmented advapi32 now repoints LookupAccountNameW/A,
LookupAccountSidW/A and LsaLookupSids at ExAdvapi (`ADVAPI32_ACCOUNT_REDIRECTS`, the originals at ordinals
1170..1174), so every caller reaches them, the RPC runtime included. Measured on Windows XP SP3 and matched
(`test/acctnametest.c`, ACCTNAME.EXE, 56 checks): the display and short names, alone or after the authority,
case-insensitively; the system's own spelling of "NT AUTHORITY"; the caller's SID buffer size left as it was on
success (XP does not write it), the sizes with their terminators on ERROR_INSUFFICIENT_BUFFER; LsaLookupNames and
LsaLookupSids on batches that mix the service accounts with SYSTEM, BUILTIN\Administrators and an unknown name --
now Windows 2000's own answer with the service accounts filled in and "NT AUTHORITY" added to the referenced
domains when missing (the earlier wrapper left the other names of such a batch unresolved); and the RPC runtime:
a binding naming "LocalService" or "NetworkService" reaches the connection (RPC_S_NOT_LISTENING for a missing
endpoint, as on XP), an unknown account stops at ERROR_NONE_MAPPED as on XP. Windows XP SP3 56 of 56, Windows 2000
56 of 56.

**2. Windows XP's per-user DWORD system parameters** (`modules/exuser/exuser_sysparams.c`). The next stop was
COMException 0x88980406 (WGXERR_UCE_RENDERTHREADFAILURE) in DUCE.Channel.SyncFlush: the composition's display set
(CDisplaySet::Init -> ReadDefaultDisplaySettings) asks DirectWrite for its rendering parameters, and
DWriteRenderingParams' constructor reads SPI_GETFONTSMOOTHING, SPI_GETFONTSMOOTHINGTYPE and
SPI_GETFONTSMOOTHINGCONTRAST -- a failed contrast query becomes HRESULT_FROM_WIN32(GetLastError()), E_INVALIDARG on
Windows 2000. Windows 2000's win32k keeps four per-user DWORDs (actions 0x2000..0x2007) in a table it fills from
HKCU\Control Panel\Desktop at logon; Windows XP's (LoadCPUserPreferences, win32k 0xBF899FA3) has six more:
ClickLockTime 1200, FontSmoothingType 1, FontSmoothingGamma 0 (GDI's own contrast, 1400, answered behind a 0),
FocusBorderWidth 1, FocusBorderHeight 1, FontSmoothingOrientation 1. Their rules, measured on Windows XP SP3: a
GET needs uiParam 0 (else ERROR_INVALID_PARAMETER) and a place for the value (else ERROR_NOACCESS), fWinIni does
not matter; a SET takes the value in pvParam with uiParam 0, SPI_SETFONTSMOOTHINGTYPE only the bits 1 and 2,
SPI_SETFONTSMOOTHINGORIENTATION only 0 and 1, the others any value; SPIF_UPDATEINIFILE stores a REG_DWORD under
Control Panel\Desktop, and with SPIF_SENDCHANGE as well WM_SETTINGCHANGE goes to the top-level windows (wParam the
action, lParam an empty section name, 100 ms each: xxxSendMessageTimeout(PWND_BROADCAST, ..., SMTO_NORMAL, 100)).
The augmented user32 repoints SystemParametersInfoW / A at ExUser (aliases 1123 / 1124); every other action goes to
Windows 2000's own. A change made without SPIF_UPDATEINIFILE lives, as XP's win32k copy does, until logoff: in a
volatile key of the user's hive, `HKEY_CURRENT_USER\ExWrapper Session`, which the registry drops with the hive --
nothing is left in the profile. Windows 2000's GDI draws no ClearType whatever the setting says; programs that draw
their own text (WPF) follow it as on XP. `test/sysparamtest.c` (SYSPARAM.EXE, 63 checks, every value and registry
entry put back): Windows XP SP3 63 of 63, Windows 2000 63 of 63.

**3. Windows XP's Text Services Framework.** WPF 3.0 stopped with DllNotFoundException "Unable to load DLL
'msctf.dll'" in TextServicesLoader.Load (Dispatcher.GetMessagePump): WPF loads the Text Services Framework on every
WPF thread once a text service is registered under HKLM\SOFTWARE\Microsoft\CTF\TIP -- Office 2010 registers one
(its "Loki CPenIMX" ink service) -- and Windows 2000 has no msctf.dll. msctf.dll is a whole Microsoft component (Office
XP brought it to Windows 2000), so it comes, like credui.dll and d3d9.dll, from the user's own Windows XP SP3 media
(`tools/xp_system_payload.py`, 5.1.2600.5512) and the installer puts it into system32 as a shared file. Its imports
Windows 2000 lacks are two: ntdll's **RtlUnhandledExceptionFilter** (`modules/exntdll/exntdll_unhandled.c`, Windows
XP's code: RtlUnhandledExceptionFilter2 with an empty description -- a present debugger told what happened word for
word as XP tells it and entered, EXCEPTION_CONTINUE_EXECUTION for STATUS_POSSIBLE_DEADLOCK, a /GS failure handed to
kernel32's UnhandledExceptionFilter first) and user32's **IsWindowInDestroy** (`modules/exuser/exuser_windowstate.c`:
XP's ValidateHwnd(hwnd)->state2 & 0x80; Windows 2000's win32k sets the same WFINDESTROY bit at the same place of
xxxDestroyWindow as XP's, and Windows 2000's own GetWindowLong(GWL_WOWWORDS) answers the window structure's state
word as XP's does). The Cicero hooks it looks up at run time in imm32 and user32 (CtfImm*, RegisterSystemThread) it
goes without, as XP's code allows. The installer registers it as Windows XP's setup does -- its own
DllRegisterServer: the thread manager's and the other classes, the text-service categories -- at once when it can
load, otherwise after the restart that makes the two exports active (regsvr32 from RunOnce), and unregisters it
before it ever removes the file. `test/tsftest.c` (TSFTEST.EXE): the filter's answers, msctf.dll loading, a thread
manager that activates, creates a document manager, has no focus document (S_FALSE) and deactivates, the input
processor profiles' language, and the class reached through COM. Windows XP SP3 9 of 9 (with no text service of a
user, XP's msctf refuses the thread manager itself, E_FAIL -- CThreadInputMgr::VerifyCreateInstance ->
NoTipsInstalled -- and WPF then goes on without it); Windows 2000 with Office 2010's text service 13 of 13.

### E6. msvcrt: Windows Vista's bounds-checked functions and float-to-integer conversions (2026-12-23)
Programs built for Windows Vista with the system C runtime import from msvcrt.dll functions only
Vista's has among the system runtimes (msvcrt 7.0.6002): the Direct3D shader compiler
d3dcompiler_47.dll (the copy browsers such as Mypal and Steam's web helper ship) and InkBall. With
the C++ and EH4 handlers (B11) they are ExMsvcrt's, exported by the augmented msvcrt.dll, each
Vista SP2's code read with Microsoft's symbols:
* `strnlen`, `memcpy_s`, `strcpy_s`, `wcscpy_s`, `strcat_s`, `wcscat_s`, `strncpy_s`,
  `wcsncpy_s`, `wcsncat_s`, `_wsplitpath_s`, `_wmakepath_s` (`exmsvcrt_secure.c`): EINVAL /
  ERANGE / STRUNCATE as Vista answers them, the destination emptied where Vista empties it, the
  invalid-parameter report where Vista makes it (`_invalid_parameter`: to the debugger, then
  back, as Vista's does with no handler set);
* `sprintf_s`, `vsprintf_s`, `swprintf_s`, `vswprintf_s`, `_snwprintf_s`, `_vsnwprintf_s`
  (`exmsvcrt_secureprintf.c`, `exmsvcrt_secureoutput.inl`, `exmsvcrt_floatcvt.c`): Vista's own
  secure printf engine (__output_s / _woutput_s) -- its format-state table, which refuses `%n`,
  `%a` and unknown letters, its string helpers' truncation and -1 / -2 answers -- with the
  floating-point conversions done as Vista's __safecrt_cfltcvt gets them done (exponent, fixed,
  general; the decimal digits from Windows 2000 msvcrt's own $I10_OUTPUT, except for a zero,
  whose sign Vista's $I10_OUTPUT keeps -- "-0.000000" -- and Windows 2000's drops);
* `_ftol2`, `_ftol2_sse`, `_ftol2_sse_excpt` (`exmsvcrt_ftol2.S`): Vista's, instruction for
  instruction -- the conversion truncated without touching the x87 control word, CVTTSD2SI
  with SSE2 (only while every x87 exception is masked, for the `_excpt` form).
`test/host/exmsvcrt_vistacode_hosttest.py` runs Vista SP2's msvcrt.dll and ExMsvcrt (on Windows
2000's msvcrt) side by side in the CPU emulator: random strings, paths, sizes and counts, random
formats over random arguments, and the conversions under every rounding mode and precision with
SSE2 off and on -- return value, errno, invalid-parameter reports and every byte of the
destination compared. A first run of 18,000 printf / string / path checks found the zero's sign
above, nothing else; after the fix, 4,000 cases per family -- 14,000 checks, 2,000 of them the
conversions (EDX:EAX, the x87 status and control words) -- found no difference. On the target,
VISTAEHT's crt-* checks (B11; acceptance #106).

### E7. shell32: Windows XP's SHSetLocalizedName (2026-12-23)
Adobe Creative Suite 4's setup (Setup.exe) looks SHSetLocalizedName up in shell32 by name (Windows
XP's ordinal 334 is another function in Windows 2000's shell32, so the augmented shell32 adds it
by name). ExShell's `exshell_localizedname.c` is Windows XP SP3's code (shell32 6.0.2900.5512,
read with its symbols: SHSetLocalizedName -> CFSFolder::SetNameOf -> _SetLocalizedDisplayName):
when the name loads from the module, it is stored in desktop.ini -- a file's under its folder's
[LocalizedFileNames], a folder's as its own [.ShellClassInfo] LocalizedResourceName --, the
desktop.ini created hidden and system and the folder made a system folder; when it does not load
and the item already has a resource name, it becomes the per-user name
(HKCU\Software\Microsoft\Windows\Shell\LocalizedResourceName), else E_FAIL; for index 0 the
item is renamed to the text before the comma as XP renames it without a window (reserved device
names, smart quotes, the hidden extension kept, no message box). Windows 2000's own
SetNameOf would show a "Rename" message box for an invalid name -- XP's path is ported instead.
XPLOCNT (`test/xplocalizednametest.c`): 18 of 18 on Windows XP SP3 and on Windows 2000
(acceptance #105).

### Start-up and logon time, with and without ExWrapper -- measured; the spin locks that could starve a thread replaced (2026-12-21, measured again 2026-12-22 and 2026-12-27)
**The whole start today: half the time of Windows 2000 alone** (2026-12-27, with A32 above and "The logon waits only for
what it needs" below). One machine -- one processor, 1 GB, a hard disk on the first IDE channel, a CD-ROM drive on the
second, a network card, a user logged on by the registry (AutoAdminLogon) --, first as it is, then with the package
installed by its Setup; three starts each, recorded on the machine by LOGONREC.EXE (`test/logonrecorder.c`). Seconds since
the system started, in the emulator:

| | Windows 2000 alone | with ExWrapper, first start after Setup | with ExWrapper, later starts |
|---|---|---|---|
| the first program (smss.exe) | 14.1, 14.1, 14.1 | 6.7 | 6.6, 6.6 |
| winlogon.exe | 15.5, 15.7, 15.7 | 8.3 | 8.1, 8.1 |
| logged on (userinit.exe) | 27.2, 27.1, 27.0 | 12.1 | 11.6, 11.6 |
| **the Start button is there** | **28.0, 27.8, 28.0** | **15.0** | **14.0, 13.9** |

What follows is the history: how a start without these two changes was measured, and what else was found.

A slow Windows 2000 start or logon with ExWrapper was reported. It was measured on the same machines with and
without ExWrapper (`harness/measure-logon.sh`: "boot" is the time until the system disk stays still at the logon
screen, "logon" the time from Enter to the first program of the Run key; `test/logontimeline.c`, LOGONTL.EXE in
the Run key, lists every process since the start with its creation time and processor time;
`test/procstartbench.c`, PROCBNCH.EXE, times starting a program that loads only kernel32 and one that loads
user32, and names the modules the second carries). All numbers are from QEMU's emulator (TCG), where code runs
10 to 20 times slower than on a real processor: they compare, they do not predict real seconds.

- **One processor, no network card:** boot 44-46 s without ExWrapper, 31.9 s with it (Windows XP's fast system
  calls, A10); logon 4-5 s both.
- **Two processors, a network card** (the machine switched to "ACPI Multiprocessor PC"): logon the same (median
  10.6 s both; single runs vary by up to 12 s in the emulator); boot about 8 s longer with ExWrapper. The
  difference is AnyDesk, installed on that machine: its service starts only with ExWrapper (it needs Windows
  XP's functions), used 11.6 s of processor time while the system started, and the service controller started
  the services after it 10.7 s later. (Windows 2000 has no `sc.exe`: the first attempt to set the service to
  manual start did nothing; the lab now sets its Start value with regedit.)
- **Starting a program:** one that loads only kernel32 starts as fast with ExWrapper (11.0 ms against 11.7 ms);
  one that loads user32 costs about 16 ms more (32.1 ms against 16.5 ms: 15 modules instead of 5). The ten more
  are ExNls and ExVersion (user32 and gdi32 import GetLocaleInfoW, CompareStringW, LCMapStringW, IsValidLocale,
  GetStringTypeA and GetVersionExA / W, which the augmented kernel32 forwards to them), ExCompat (AppInit_DLLs)
  with ExKernel for the process's activation context, and through them ExCore, ExNtdll, advapi32, rpcrt4,
  ExAdvapi and ExRpcrt4. OPEN, to be weighed against compatibility: ExCompat could load ExKernel only for an
  image that has a manifest (as Windows XP creates a default activation context only then), and the NLS and
  version forwarders could be served by routines inside the augmented kernel32 for the cases user32 asks. (A
  process that starts programs -- Explorer, cmd, userinit -- needs ExKernel's CreateProcess interposition for
  its children's activation contexts whatever its own manifest, and a program that loads advapi32 loads ExAdvapi
  and ExRpcrt4 anyway: Windows 2000's rpcrt4 imports advapi32's RegOpenCurrentUser and advapi32 rpcrt4's
  RpcServerRegisterIfEx, both repointed -- so the saving is mostly for programs that start nothing.)
- **Measured again (2026-12-22, run 19: two processors, a network card, AnyDesk's service set to manual start on
  both machines, three rounds each, the ExWrapper machine upgraded to this build first).** Boot to a still logon
  screen: median 81.5 s without ExWrapper, 60.9 s with it. Logon: 7.1, 11.1 and 6.6 s without, 11.1, 7.1 and
  9.6 s with -- the same spread on both machines: the slow runs, with ExWrapper and without, are those in which
  Explorer used about 3.5 s more processor time (5.4 s, or 8.6 to 9.1 s). Processor time while the system started
  (medians, without -> with): winlogon 11.2 -> 12.5 s, services 8.3 -> 8.9 s, spoolsv 1.3 -> 1.5 s, and
  ExSvcHost (ExWrapper's Local Service / Network Service host) 2.3 s; the rest the same. Starting a program: one
  that loads only kernel32 28.9 -> 26.6 ms (faster with ExWrapper), one that loads user32 43.8 -> 68.8 ms (5 -> 15
  modules, the same ten as above).
- **Where the logon's time goes** (a sampling profile through QEMU's monitor: every processor's EIP and CR3 every
  10 ms, CR3 named from the kernel's process list, EIP from the modules' fixed bases; two logons with ExWrapper,
  one without): Explorer is the busiest process on both machines, 87-89% of its samples in the kernel, most of
  them in the same two short routines in low kernel memory below ntoskrnl (`pushfd; cli; out 0x7E, al`, then the
  processor's number from its PCR and a per-processor flag) -- Windows 2000's own code, as busy without
  ExWrapper. ExWrapper's modules appear in a handful of samples (ExCompat
  and ExKernel one each in userinit and in mobsync). The one sizeable extra on the ExWrapper machine is AnyDesk's
  own program, which its Run key starts at logon (it runs on Windows 2000 only with ExWrapper): 8 to 11% of every
  sample during the logon. So ExWrapper does not delay the logon; what it adds is the ten modules each window
  program loads -- about 25 ms per program in the emulator, a millisecond or two on a real processor -- and the
  service host's start, and a program that ExWrapper lets run (AnyDesk) costs what it costs.

**Fixed: locks that could starve a thread.** A sampling of the processors (QEMU's monitor, every few
milliseconds) found them mostly idle; the code review behind it found test-and-set spin locks that never backed
off: ExNtdll's and ExKernel's SList locks (two different locks for the same lists), the vectored-exception
handler list, the DLL directory, GDI's attribute table, the Side-by-Side cache and the session-change
subscribers. A thread waiting for such a lock called Sleep(0), which gives the processor only to threads of the
same priority: on one processor, a waiter of higher priority than the holder (a boosted foreground thread, a
service at another priority class) kept the holder from running until the balance-set manager raised the
starved thread's priority -- about four seconds; on two processors the waiter burned a processor. The SLists are
now Windows XP's lock-free code (E3); every other lock goes through `ExSpinLockAcquire` (`include/excore.h`):
64 spins with the processor's pause hint, then SwitchToThread, which yields to any ready thread of the
processor, and on every 16th round Sleep(1), which lets a lower-priority holder run.

### The logon waits only for what it needs, as on Windows XP: not for the network, for no slow service, not for the sound system -- DONE (ExWinlogon + ExCompat + installer, 2026-12-27)
Reported by a user whose machine logs on by itself (AutoAdminLogon): the screen stays empty for many seconds before the
desktop comes, longer still with AnyDesk installed. Somebody who types a password never sees it -- the waits below run
out behind the logon window.

**Measured** in machine time: QEMU counting instructions (`-icount shift=0,sleep=off`: a processor of 1000 million
instructions a second, idle time skipped), so that the numbers are those of a real machine and not of the emulator;
`test/logontimeline.c` from the Run key lists when each process was created. From winlogon's creation to userinit's:

| Machine, logging on by itself | Windows 2000 alone | ExWrapper before | ExWrapper now | Windows XP SP3 |
|---|---|---|---|---|
| network card, a DHCP server that answers at once | 9.7 s | 9.2 s | **1.0 to 1.3 s** | -- |
| network card, nobody answers | -- | 11.4 s | **0.8 s** | -- |
| AnyDesk 9.8.5's service (runs only with ExWrapper) | -- | 10.2 s | **1.0 s** | 2.3 s |
| the same at 125 million instructions a second | -- | 27.6 s | **2.7 s** | -- |
| WaitForNetwork = 1 (the wait asked for) | -- | -- | 9.6 s | -- |
| Safe Mode, to the desktop (emulator seconds) | 145 s | over 2 minutes | **about 28 s** | 25 s |

ExWrapper itself never made the logon slower; Windows 2000 waits for things Windows XP does not wait for. Each was
found in a RAM dump of the waiting machine (winlogon's main thread, its stack and what it waits for) and read in both
systems' code:

1. **The network.** winlogon's WaitForServices (5.0.2195.6714 @ 0x01005D41) ends with WaitForMUP: the event
   "wkssvc:  MUP finished initializing event", which the Workstation service sets when its start is over -- and that sits in
   mrxsmb.sys until every network card has its DHCP address. Windows XP SP3 (winlogon @ 0x0103CE23) waits for it only on a
   member of a domain (WsInAWorkgroup: the primary domain in the LSA policy has a SID) or when the administrator sets
   WaitForNetwork under Winlogon, and only when the computer's group policy is applied in the foreground.
2. **SamSs.** winlogon waits up to 15 seconds for the security accounts manager's service, looking every 500 ms (Windows
   XP: every 50 ms). Windows 2000's SamSs has no load order group, so the service controller starts it among the rest in
   alphabetical order, each after the one before has reported in: AnyDesk's service, whose program unpacks itself for
   3.1 thousand million instructions at every start (the same on Windows XP), comes first. Windows XP has SamSs in the
   group "LocalValidation", dependent on RPCSS.
3. **The sound system.** winlogon loads winmm.dll as soon as it starts. Windows 2000's winmm (5.0.2161.1,
   WndProcPnpNotify) registers for the arrival of sound devices with the Plug and Play service, which is not there yet;
   it tries again after 3 seconds. Until it succeeds PlaySound does not return (it waits for winmm's own event, up to
   30 seconds) -- and winlogon's main thread plays the sounds of all windows, the "open" sound of its own first window
   included, with or without a sound card. On Windows XP the audio service registers (audiosrv.dll), not winmm. This wait
   was hidden behind the first two.
4. **The sound card.** Found later, in a user's recording: the machines of the table have none. winmm answers no question
   before it has looked for the sound devices (ClientUpdatePnpInfo), and while Windows starts that means loading the audio
   drivers. winlogon's main thread asks twice and stands still each time: PlaySoundW for the sound of its first window
   (0x01001F63 in 5.0.2195.6997), with SND_ASYNC, which is about the playing alone; and MigrateAllDrivers at the logon
   (0x01004AF3), which brings the list of MIDI devices up to date. On the user's machine that was 1.3 of the 2.6 seconds
   from winlogon to userinit; on the test machine with an AC'97 card 3.9 of 4.6. Windows XP's winlogon (5.1.2600.5512) puts
   the sounds of windows into a queue before a logon, which a worker thread plays (SasQueueSoundEvent, 0x01024F92; the worker
   0x01024C28), and does not call MigrateAllDrivers, an empty function in its winmm.
5. **In Safe Mode, SamSs for two minutes.** winlogon's limit is 120 seconds there, on both systems, and neither lists SamSs
   under Control\SafeBoot, so neither starts it. Windows XP's service controller gives a service it leaves out the exit code
   ERROR_NOT_SAFEBOOT_SERVICE (ScStartMarkedServices), and winlogon goes on; Windows 2000's skips it without a trace, its
   status goes on saying "never started", and winlogon waits until the limit.

**What ExWrapper does.** `modules/exwinlogon/exwinlogon_startup.c`, called by ExCompat (AppInit_DLLs) before
winlogon's own code runs, points five of winlogon's imports at routines of its own, in memory only: OpenEventW answers
that one event name with ERROR_NO_NETWORK where Windows XP would not wait (WaitForMUP ends at once; the event itself
is untouched), OpenServiceW and Sleep turn the 500 ms of the service wait into Windows XP's 50 -- and OpenServiceW
answers ERROR_NOT_SAFEBOOT_SERVICE for a service this Safe Mode does not start, by the service controller's own rule
--, and LoadLibraryA -- how winlogon's delay-load code gets winmm -- sets winmm's 3 seconds to 50 ms for the first 3
seconds, under the loader lock, so that winmm's own thread cannot set its timer first. GetProcAddress gives winlogon
two routines of `modules/exwinlogon/exwinlogon_sound.c` in place of winmm's: PlaySoundW leaves the sounds of windows
to a thread, as the user they were asked for, until winmm has come back from its search once, and MigrateAllDrivers
does all it did on a thread that acts for the same user; both keep winlogon's exception handler around other people's
sound drivers. With the AC'97 card winlogon reaches userinit after **0.6 s instead of 4.6**, and the sounds at the
logon dialog are played as before (recorded and compared). The installer (`exwrapsetup.c`, Section 10o) gives SamSs
Windows XP's group and dependency, and the group its place in the service controller's list: right before
"SpoolerGroup", where Windows 2000 starts RPCSS today (Windows XP has it before the network's groups, but Windows 2000
loads afd.sys, which RPCSS needs to listen, with the group "TDI"). The install record's "LogonServiceOrder" says what
was added, and the uninstall takes exactly that away.

**What stays as it was.** A member of a domain keeps every wait: Windows 2000's userenv always applies the computer's group
policy in the foreground, the case in which Windows XP waits, too. The time limits (15 and 120 seconds) are unchanged. In
Safe Mode the service controller looks services up by their own name, so SamSs's group changes nothing there. Services go on starting while the user logs on, as on Windows XP. A persistent network drive on a file server is
connected when the first program of the Run key looks (two logons of two): winlogon's WNetRestoreConnection waits for the
Workstation service itself, so only a user who has such drives waits for the network, and only for them.
Upgrade acceptance #122 ran with all of this and with the event trace service of the next section; its uninstall check,
which compares SamSs, the Wmi service and the service controller's list with the reference machine, is clean. On the
machine with Office 2010 and a sound card the logon still brings winmm's list of MIDI devices up to date: its entry, marked
before a start, was written anew by the logon, as with Windows 2000's own order.

**A recorder for machines that cannot be measured here:** `test/logonrecorder.c` (LOGONREC.EXE, built with the test
programs). Started by the user it installs itself as a service and asks for a restart; it records the start -- processes,
processor time, every service's states, the moments the desktop, the taskbar and the Start button appear, and for winlogon,
userinit, Explorer and the service controller every wait of a second or longer with the thread's stack -- and, started
again, removes itself and shows the report. It records until the Start button has been there for 30 seconds, however late
that is. It may be started from a CD, whose files are all read-only: its copy in the Windows folder is an ordinary file, so
that nothing of it stays behind (tested: installed over a read-only copy left there, recorded, removed, installed and
removed once more).

#### The desktop does not wait for the services either: event trace providers can register from the start -- DONE (installer Section 10o, 2026-12-27)
The same user heard the startup sound and then looked at an empty screen, the mouse pointer on it, for about 15 seconds.
His recording: Explorer started at 20.1 s; its desktop and taskbar were still not there at 60.3 s, when the recording
ended. In between, its main thread was in one and the same sleep (module + offset, resolved in Update Rollup 1's files):

    ADVAPI32+3497 < +179D4 < +3570 < ... < ADVAPI32+17B41 < GROOVEEX+3F0A7 < ADVAPI32+18496 (RegisterTraceGuidsA)

`GROOVEEX.DLL` is Office 2010's shell extension of SharePoint Workspace (Groove): Explorer loads it for its
ShellExecuteHooks and icon overlays before it shows the desktop, and it registers an event trace provider.

* **Windows 2000** keeps the machine's providers in a service, "Wmi" (wmicore.dll in services.exe), started on demand.
  advapi32's RegisterTraceGuids finds the service's RPC interface missing (RPC_S_UNKNOWN_IF) and calls the routine at
  0x340C (5.0.2195.7038): it asks QueryServiceLockStatus whether the service controller's database is locked, and as long as
  it is, sleeps 50 ms, 100 ms, 150 ms ... (up to 5 seconds each, up to 300 times) before it opens and starts the service. The
  service controller keeps its database locked from the first automatic service to the last. On the user's machine the
  Workstation service ran at 43.1 s (the network's address), the Browser at 50.7, the Messenger -- the last one -- at 58.2,
  Wmi at 59.4, and Explorer went on at 60.2. A slow service (AnyDesk's) adds its time to the wait just the same.
* **Windows XP SP3** registers in the kernel: advapi32 (WmipRegisterGuids, RVA 0x28A07 in 5.1.2600.5512) sends the provider
  to `\\.\WMIDataDevice`. No service has to run, nobody asks for the lock.

**What ExWrapper does.** Windows 2000's service does what Windows XP's kernel does, and EnableTrace, ControlTrace, WMI and
ExAdvapi's EnumerateTraceGuids rely on it; it only has to be there from the start, as the kernel is. The installer lets it
start automatically, in the last load order group before SamSs's that Windows 2000 has services in ("PlugPlay"): it runs
before anybody can log on, so no program of a logon ever meets the loop. The same wait ends for a service that registers a
provider while it starts -- it used to wait for the lock the service controller held until that very service reported in.
A Wmi service that somebody has disabled stays disabled. The install record's "LogonServiceOrder" has two bits more; the
uninstall takes the group away and gives the start type back, unless somebody has changed it since.

**Measured** on the machine with Office 2010, in the machine time explained above, from Explorer's creation to its taskbar:

| Office 2010 installed | before | now |
|---|---|---|
| network card, a DHCP server that answers at once | 18.7 s | **0.14 s** |
| network card, nobody answers | not within 42 s | **0.28 s** |

`test/tracegtest.c` (TRACEGT.EXE) checks it without a restart: it locks the service controller's database itself and
registers a provider on another thread -- 0 ms on Windows XP SP3 and on Windows 2000 with ExWrapper -- and checks the
service's start type, state and group on Windows 2000 (28 of 28 on Windows XP SP3, 31 of 31 on Windows 2000).

### .NET Framework on Windows 2000: what the real installers need (2026-12-22)
**Where it stands (run of 2026-12-22, a copy of an acceptance machine with Office 2010):** 2.0 SP1, 3.0 and 4.0
install with their own setups (4.0: 3010, no forced restart); NETHELLO and NETFORMS pass on the 2.0 and 4.0 runtimes,
NETWPF on the 3.0 and 4.0 runtimes since E5 (above), and since B28 the XPS Document Writer prints (XPSPRINT 8 of 8)
and NETXPS -- WPF reading and writing XPS documents, System.Printing and the PrintTicket provider -- passes 5 of 5 on
the 3.0 and 4.0 runtimes. Windows Communication Foundation runs: NETWCF (`test/dotnet/NetWcf.cs`: a ServiceHost with
BasicHttpBinding through the HTTP Server API, NetTcpBinding with transport security -- the caller's Windows identity
-- and NetNamedPipeBinding) 5 of 5 on the 3.0 and 4.0 runtimes; and Workflow Foundation: NETWF (`test/dotnet/NetWf.cs`:
the WorkflowRuntime, a sequential workflow of code activities and a delay activity) 3 of 3 on the 4.0 runtime, and on
the 3.0 runtime since B29, which lets Windows Installer 4.5 run WF 3.0's performance counter installer (an EXE custom
action). WPF 3.0's setup builds its font cache data file in the LocalService account's Local AppData since B30 (the
service accounts' profiles as Windows XP's userenv makes them; before, "Error 2004. Method SHGetFolderPath failed").
.NET Framework 3.5 and 3.5 SP1 install with their own full setups (`Net_Framework_3_5.exe`, then
`Net_Framework_3_5_SP1.exe`, both `/q /norestart`: exit 0) since B31 (the XPS Essentials Pack in 3.5 SP1 reads the
service pack from the registry), and run: NETLINQ (`test/dotnet/NetLinq.cs`, built with the v3.5 csc.exe) 12 of 12
-- LINQ to Objects and grouping, expression trees, HashSet, LINQ to XML, ReaderWriterLockSlim, TimeZoneInfo
(74 zones), named pipes, AesCryptoServiceProvider, SHA256, the DataContractJsonSerializer and a WCF REST endpoint
(WebHttpBinding through the HTTP Server API) -- on the 2.0.50727.3053 runtime. OPEN: WCF's WMI decoupled provider
(below).

The .NET Framework installers the user supplied (`dotnetfx.exe` 2.0, `NetFx20SP1_x86.exe`, `dotnetfx3.exe` 3.0,
`dotNetFx40_Full_x86_ia64.exe` 4.0) were run silently on a copy of an acceptance machine (Windows 2000 SP4 + Update
Rollup 1 + ExWrapper + Office 2010), the 3.0 and 4.0 setups through ExWrapper's Windows XP SP3 presentation
(ExCompatCfg / ExSpoof), as a user would; then the Frameworks' own C# compilers built and ran
`test/dotnet/NetHello.cs` (console: collections, invariant formatting, UTF-8, files, the thread pool, exception
unwinding, garbage collection), `NetForms.cs` (Windows Forms: controls, painting, GDI+), `NetWpf.cs` (WPF: layout,
composition, RenderTargetBitmap) and `NetXps.cs` (XPS documents read and written by WPF, System.Printing, the
PrintTicket provider; B28). The archive's `5) add NetFx3SP1.reg` -- a registry file that pretends .NET
Framework 3.0 SP1 is installed so that the .NET 3.5 package agrees to run -- is not used: .NET 3.5 needs the real
3.0 SP1 (in the full `dotnetfx35.exe`), which the archive does not hold.

- **.NET Framework 2.0 SP1: installs and runs.** (2.0 RTM's own `install.exe` answered 4121; the SP1 package installs
  2.0 with SP1 by itself.) csc.exe 2.0.50727.1433 compiles; NETHELLO 7 of 7, NETFORMS 6 of 6. A repair since B29
  (`msiexec /i {B508B3F1-A24A-32C0-B310-85786919EF28} REINSTALL=ALL REINSTALLMODE=omus`, 0, "Configuration completed
  successfully") runs every EXE custom action; its log keeps one Info 1721, the commit action DD_CA_PatchInstall_X86
  (`netfxsbs20.exe /install`, type 3682: allowed to fail): the package does not carry that program -- its File table
  has NETFXSBS10.exe, and the machine's Framework folder holds NETFXSBS10.exe and no netfxsbs20.exe -- so the action
  fails wherever nothing else put the program there, whatever the Windows version: the package's own, not Windows 2000's.
- **.NET Framework 4.0: installs and runs (run of 2026-12-22).** With the Windows Imaging Component left installed
  by the 3.0 setup's attempt, `dotNetFx40_Full_x86_ia64.exe /q` exits 0 (Framework\v4.0.30319); its own csc.exe
  builds the checks, and on the 4.0 runtime NETHELLO passes 7 of 7 and NETFORMS 6 of 6. The WPF 4 check follows
  (its first run referenced WindowsBase.dll outside Framework\v4.0.30319\WPF, a mistake of the lab batch). Before:
- **.NET Framework 4.0: its setup now runs, and stops at its WIC prerequisite.** It first could not start -- "The
  procedure entry point EnumerateTraceGuids could not be located in the dynamic link library ADVAPI32.dll" (its
  SetupEngine.dll imports it): now Windows XP's EnumerateTraceGuids (`exadvapi_traceguids.c`, below; acceptance run
  #82: TRACEGT 25 of 25 on Windows 2000, as on Windows XP SP3). Its setup then read its package description through
  MSXML 3's DOMDocument30 -- on the lab machine registered from an earlier test data disk (`\XPMSXML3`,
  OFFICE_INSTALL.md), so "Class not registered"; with Windows 2000's own msxml3.dll registered again (as on a
  user's machine) the setup checks its blockers, verifies every package signature and starts netfx_Core_x86.msi,
  whose launch condition stops it: "You must install the 32-bit Windows Imaging Component (WIC) before you run
  Setup" (CA_Block_WIC_NotPresent_x86, 1603). The .NET 4 package carries no WIC; it is the one .NET 3.0 installs.
- **The Windows Imaging Component's package installer removes the catalog it installed -- DONE since (B23):**
  CryptCATAdminRemoveCatalog and Windows XP's enumeration rule in ExTrust.
- **.NET Framework 3.0: 1603 in the Windows Imaging Component package** (`WIC_X86_ENU.exe`) -- the gate of 3.0 and
  4.0 alike. WIC is installed by Microsoft's Package Installer (update.exe 6.3.4.0), which reads the system's
  version and, on Windows XP or later, resolves setupapi's functions by the names Windows XP gave them
  (pSetupStringTable*, pSetupGetFileTitle, pSetupVerifyCatalogFile, pSetupInstallCatalog, pSetupGetRealSystemTime,
  SetupVerifyInfFileW; its LoadFunctions, read with its symbols); Windows 2000's setupapi exports most of the same
  code under its older names, so "InitializeCustomStringTable: Failed to create a custom string table". Now
  **setupapi's Windows XP names** (below); with them and the catalog removal (B23) the WIC package installs (exit
  0, run of 2026-12-22).
- **.NET Framework 3.0: installs (run of 2026-12-22, with the kernel image's version presentation below).**
  `dotnetfx3.exe /q /norestart` through ExSpoof exits 0: RGB Rast, MSXML 6, WIC and the XPS pack (now its Windows XP
  payload: "FileVersion of ...\ntoskrnl.exe is Greater or Equal To 5.1.0.0", prntvpt.dll, PrintFilterPipelineSvc.exe and
  FilterPipelinePrintProc.dll copied, `regsvr32 prntvpt.dll` 0), then Windows Communication Foundation, Windows
  Presentation Foundation (its NGEN of PresentationCore, PresentationFramework, ...) and Windows Workflow Foundation
  each 0x0, the Framework's DepCheck_Result 0 and its MSI ERROR_SUCCESS ("SETUP EXIT CODE - 0"). WCF's registration
  (ServiceModelReg.exe) reserved its HTTP namespace (the HTTP Server API, B22) and installed the Windows CardSpace and
  Net.Tcp Port Sharing services. What does not yet behave as on Windows XP (OPEN):
  * **WCF's WMI provider:** ServiceModel.mof registers a decoupled provider (`__Win32Provider { Name = "ServiceModel";
    HostingModel = "Decoupled:Com"; }`, no CLSID): the service process registers its objects with WMI at run time
    through IWbemDecoupledRegistrar, Windows XP's decoupled-provider hosting, which Windows 2000's WMI does not have.
    ExCompat's rendering in mofcomp drops the HostingModel assignment, and a provider without a CLSID is then refused
    ("0x80041012 Invalid provider registration"); ServiceModelReg reports "WMI classes are not installed" and goes on.
    WCF itself works without it -- only WMI management of WCF services needs it. Windows XP's decoupled provider
    support (wbemcore's decoupled registrar and its provider proxy) is the piece to port.
  * **The XPS Document Writer printer:** the XPS pack's `printfilterpipelinesvc.exe /RegServer <source>` -- which on
    Windows XP copies the filter pipeline print processor into the print processor folder, registers it, and adds
    the "Microsoft XPS Document Writer" driver (msxpsdrv.inf), its port XPSPort: and the printer -- answered 2, so
    the print processor was not copied and `regsvr32 FilterPipelinePrintProc.dll` answered 3; which step answers 2 on
    Windows 2000 is the next question (the pack and the Framework still report success). DONE since: B27 (the
    driver's APD_COPY_FROM_DIRECTORY and the "Windows x64" environment) installs the printer, and B28 (the driver
    refused to load below Windows XP SP2) lets it print.
- **.NET Framework 3.0: its XPS pack took the Windows 2000 payload, so the Framework itself was never attempted --
  DONE since: the kernel image's version, as the presented Windows reports it (below).** After WIC, the XML Paper
  Specification Shared Components Pack (`XPSEPSC-x86-en-US.exe`, update.exe 6.2.29.0) chooses its payload by
  update.inf's W2K.Condition, `GreatOrEqualOp=CheckFilever, System32.files, ntoskrnl.exe, >=, 5.1.0.0`: "FileVersion
  of C:\WINNT\system32\ntoskrnl.exe is Less Than 5.1.0.0", so it installed only the XPS shell handlers (XpsSvcs.dll,
  XPSSHHDR.dll) and left out the Print Ticket services (prntvpt.dll) and the print filter pipeline
  (PrintFilterPipelineSvc.exe, FilterPipelinePrintProc.dll) -- whose registration steps then failed with 2 and 3.
  The 3.0 setup detects the pack by prntvpt.dll's version (FileVersionCheck, 6.0.5824.16384), found 0.0.0.0 after
  the pack "succeeded", and its DepCheck stopped the root MSI before MsiInstallProduct ("DepCheck_Result: 1",
  "bAttemptInstall: 0", 1603) -- WCF, WPF and WF, which the root installs, were never attempted, and everything
  rolled back. The pack's Windows XP payload runs on Windows 2000 with ExWrapper: tools/xp_program_import_audit.py
  finds every import of its 13 images there (prntvpt.dll's IsValidDevmodeW is ExSpool's), and prntvpt.dll's one
  version check asks only for an NT platform of major version 5 or later. The MSI server already answers
  VersionNT 501 and ServicePackLevel 3 (the .NET 4 core MSI's log), so the launch conditions of wpf.msi ("Windows
  XP SP2 and Windows Server 2003 SP1") are not the obstacle.
- **WCF's registration needs the HTTP Server API -- DONE since (A19, A20, B22).** `System.ServiceModel.Install`
  (3.0, managed) and `ServiceModelReg.exe` (4.0, native, a static import of httpapi.dll) reserve
  `http://+:80/Temporary_Listen_Addresses/` with HttpInitialize(HTTP_INITIALIZE_CONFIG) / HttpSetServiceConfiguration;
  4.0's ServiceModelReg stops with an error when that fails (CHttpNamespaceReservationInstaller::Run). Windows XP's
  own httpapi.dll and http.sys now run on Windows 2000 over ExNtos.sys's kernel exports and memory condition
  events.
- **WPF's milcore.dll (3.0) and WPFFontCache_v0400.exe (4.0) import rpcrt4's RpcServerUnregisterIfEx.** Windows XP's
  (rpcrt4 77EB8FE1): RpcServerUnregisterIf(IfSpec, MgrType, wait for calls), then the interface's strict context
  handles destroyed on every address -- run down first when asked (DestroyContextHandlesForGuard with the guard
  &RPC_SERVER_INTERFACE.InterfaceId, the same guard Windows 2000's NDR gives strict context handles). Windows 2000
  keeps a server's context handles per association (the NDR's association context: a mutex and a list of 72-byte
  records with the guard at +10h and the rundown routine at +0Ch). DONE since (B24): the walk over the server's
  addresses and associations, as Windows XP walks its own.

**EnumerateTraceGuids** (`modules/exadvapi/exadvapi_traceguids.c`). Windows XP's code (advapi32 77E2AE59): the
caller's array checked inside an exception handler (ERROR_INVALID_PARAMETER, ERROR_NOACCESS for an unreadable array),
the registered GUIDs and their properties asked for with room for 100 and again with room for all, every
WMI_GUIDTYPE_TRACECONTROL record copied while there is room (ERROR_MORE_DATA beyond), the count in *GuidCount, the
answer as the last error. Windows XP asks its kernel (IOCTL 0x224160, WmipEnumerateGuids /
WmipGetGuidPropertiesFromGuidEntry); Windows 2000's registration authority for WMI and event tracing is the WMI
service, wmicore.dll in services.exe, and its GUID enumeration (procedure 6 of interface
3ba0ffc0-93fc-11d0-a4ec-00a0c9062910 on ncacn_np:[\pipe\ntsvcs], the one Windows 2000's WmiEnumerateGuids calls)
already computes each GUID's record by the same rules as XP's kernel -- Windows 2000's advapi32 merely asks for no
records. ExAdvapi opens a session (procedure 0), asks for the GUIDs with their records (procedure 6) and closes the
session (procedure 1), the three requests marshalled by hand in NDR over the RPC runtime's message interface; the
logger id 0xFFFF, which wmicore writes as 0xFFFFFFFF, is given as Windows XP gives it. The exception guard is
ExCore's new ExCoreGuardedCall (a __try / __except around a routine). `test/tracegtest.c` (TRACEGT.EXE): two
providers of its own registered, one enabled in a trace session of its own (flags 5, level 4), every record and
answer checked at each step -- Windows XP SP3: 25 of 25 (the session's logger id 2; XP's kernel keeps a GUID's
entry listed for a while after its last registration is gone, which the test reports rather than judges).

**The kernel image's version, as the presented Windows reports it** (`modules/excompat/exc_kernelimage.c`,
ExCompat.dll). ExCompat and ExSpoof present an installer with Windows XP SP3 through its PEB, which GetVersion,
GetVersionEx, RtlGetVersion and VerifyVersionInfo answer from; update.exe asks a second way, by the version resource
of the kernel image. update.exe 6.2.29.0, the XPS pack's, reads it itself (its MyGetFileVersionInfo: CreateFileA,
CreateFileMappingA, MapViewOfFileEx, FindResourceA on the view's base with the low bit set, LoadResource, then
VerQueryValueA "\" and VS_FIXEDFILEINFO dwFileVersionMS/LS) and asks version.dll's GetFileVersionInfoA only when
FindResourceA fails; Windows 2000's GetFileVersionInfo does the same through LoadLibraryExW(LOAD_LIBRARY_AS_DATAFILE),
FindResourceW and LoadResource. (A first version that redirected version.dll's GetFileVersionInfoW passed its own
test, KRNLVER, and missed update.exe: the .NET run still read "Less Than 5.1.0.0".) So the presentation is made where
both pass, kernel32's LoadResource. In a presented process -- one whose PEB reports a newer Windows than
KUSER_SHARED_DATA's NtMajorVersion / NtMinorVersion, whoever wrote it: ExCompat from its store, ExSpoof at launch, a
presented parent through the CreateProcess hook -- ExCompat maps the system directory's ntoskrnl.exe as data, notes
the memory manager's name for the mapped file (NtQueryVirtualMemory, MemoryMappedFilenameInformation: its NT path)
and keeps its version resource twice: as in the file, and with the presented Windows' kernel image version in the
four version numbers of VS_FIXEDFILEINFO (the root checked to be a 32-bit "VS_VERSION_INFO" whose fixed
information lies inside the resource). It then verifies Windows 2000 SP4's LoadResource prologue (SP4 and Update
Rollup 1, 5.0.2195.7006: `55 8B EC 6A FF`, then `68 imm32`) and points the function, in this process's copy-on-write
page of kernel32, at a redirect that calls Windows 2000's own function through a trampoline and gives the
presented copy instead of its answer only when the resource is, byte for byte, the kernel image's version resource
(its size compared first, then its bytes -- every other resource costs one SizeofResource more) and lies in a view
of the kernel image itself (the region's mapped-file name is the kernel image's: a copy of the file elsewhere is
another file). The last error the real function left is restored; the file, the StringFileInfo text and every
other resource are untouched. The version is the one the presented service pack shipped (a table of the released
kernel images: Windows XP 5.1.2600.0 / .1106 / .2180 / .5512 for SP0-SP3, Server 2003 .0 / .1830 / .3959, Vista
6.0.6000.16386 / 6001.18000 / 6002.18005, Windows 7 6.1.7600.16385 / 7601.17514; build.0 otherwise). Programs that
are not presented read the genuine Windows 2000 kernel version. `test/kernelversiontest.c` (KRNLVER.EXE): the
genuine resource read by walking the file's resource directory by hand; run plain, every read is the file's own
resource byte for byte; run /given after `ExCompatCfg /set KRNLVER.EXE xpsp3` and again through ExSpoof, the kernel
image's resource carries 5.1.2600.5512 as file and product version -- read as update.exe reads it (a data view,
FindResource, LoadResource), as a data-file module, and through GetFileVersionInfoW / A by full path (wide and
ANSI), upper case, short path and bare name -- every other byte as in the file, while a copy of the file (by its
view and through version.dll) and kernel32.dll keep their own. Windows XP SP3: 12 of 12 (every read the file's own:
its kernel image is 5.1.2600.5512, what the presentation reports for Windows XP SP3); Windows 2000 (the machine of
acceptance run #88, upgraded): 12 of 12 plain, given by ExCompatCfg and given by ExSpoof.

**setupapi's Windows XP names** (`modules/exsetup/`, `tools/augment_sysrepl_office.py` SYNONYMS / FORWARDERS /
REDIRECTS, the recipe's new `synonym` record). Windows XP SP3's setupapi (5.1.2600.5512) exports 87 names Windows
2000's (5.0.2195.6622) lacks. About fifty are Windows 2000's own private exports renamed with a "pSetup" prefix;
each pair was compared function by function with Microsoft's symbols for both builds (calls, constants, data
layouts, argument bytes -- the compiler is what differs: hot-patch prologues, SEH helpers, the string table moved
into helper functions, its lock taken through LockPrivateResource instead of an inline WaitForMultipleObjects).
34 of them are now **second names of Windows 2000's own functions** in the augmented setupapi -- a new recipe record,
`synonym ORDINAL MODE NAME ORIGINAL`, a named export at the original export's code address (the installer's
augmenter, `exaugment.c`, applies it like a forwarder: a name the DLL has wins, a missing original fails the DLL;
`test/host/exaugment_hosttest.py` holds it to the build's DLLs and to synthetic cases): the pSetupStringTable*
family (13), pSetupMalloc / pSetupFree / pSetupRealloc (the private heap: Windows XP's MyMalloc / MyFree are other,
LocalAlloc-based functions kept for old callers), pSetupDuplicateString, pSetupMultiByteToUnicode /
UnicodeToMultiByte, pSetupCaptureAndConvertAnsiArg, pSetupFreeStringArray, pSetupConcatenatePaths,
pSetupAppendStringToMultiSz, pSetupDoesUserHavePrivilege, pSetupEnablePrivilege, pSetupOpenAndMapFileForRead /
UnmapAndCloseFile, pSetupGetInfSections, pSetupInfIsFromOemLocation, pSetupGetFileTitle,
pSetupCenterWindowRelativeToParent, pSetupOutOfMemory, pSetupAcquireSCMLock, pSetupRetrieveServiceConfig. So one
allocator and one string-table implementation serve every name, as on Windows XP. (ExSetup's own string table and
helpers, which no program could reach, are gone.)

The functions whose code Windows XP changed are **ExSetup's, each Windows XP SP3's code**: pSetupVerifyCatalogFile
(setupapi's global flags, then WinVerifyTrust under the driver-signing policy with Windows XP's 12-field
WINTRUST_DATA), pSetupInstallCatalog (the global flags; CryptCATAdminAddCatalog under the new base name through
setupapi's own allocator; ERROR_ALREADY_EXISTS is success, with the installed path resolved as Windows XP's
CryptCATAdminResolveCatalogPath joins it -- Windows 2000's wintrust lacks that export but builds the same directory,
system directory + CatRoot + subsystem GUID; the path copied with a bound), pSetupModifyGlobalFlags and
pSetupSetGlobalFlags (Windows 2000's own pSetupSetGlobalFlags is repointed at ExSetup, its original kept at alias
1100: Windows XP pins PSPGF_MINIMAL_EMBEDDED | PSPGF_NO_SCE_EMBEDDED -- its GlobalSetupFlagsOverride starts as
0xC0 -- so no caller can switch "embedded" on and skip the catalog checks; found when the test showed Windows XP
refusing the bit), SetupGetNonInteractiveMode / SetupSetNonInteractiveMode (now on Windows 2000 setupapi's own
PSPGF_NONINTERACTIVE, which its dialogs already obey -- the former ExSetup kept a private flag nothing read),
pSetupIsUserAdmin (Windows XP's AccessCheck against a descriptor granting only BUILTIN\Administrators, so a
deny-only group does not count) and **pSetupGetRealSystemTime**, Windows XP's driver-signing policy channel: a
query returns the time with the policy hidden in wMilliseconds, a request keyed with the machine's seed sets it.
Windows XP guards the two Policy bytes with an MD5 hash and the seed (PrivateHash) and puts back any value whose
hash does not match; Windows 2000 keeps the same bytes unguarded -- its own Driver Signing dialog writes them and
its setupapi reads them directly -- so checking Windows XP's hash would undo every choice made in Windows 2000's
dialog. ExSetup reports the policy exactly as Windows 2000's setupapi reads it (GetCurrentDriverSigningPolicy's
machine half) and writes a requested one where that dialog keeps it.
`test/xpsetupapitest.c` (XPSETUPT.EXE): every name resolved and called through setupapi -- the string table
(interning, both lookups, the lower-cased text, extra data, the enumeration, a duplicate), the helpers, the mapped
file, the OEM-location test, a service's configuration, the privileges, the global flags (the embedded bits
pinned), both catalog functions (a system catalog verified as setupapi's own VerifyCatalogFile answers, the
autofail flag, a file that is no catalog not installed) and the policy channel against the registry -- Windows XP
SP3: 93 of 93.

OPEN in setupapi: SetupVerifyInfFileA/W (Windows XP's INF signature check through setupapi's own INF loading and
VerifyDeviceInfFile, with the signer's name and version; Package Installer uses it only for device INFs); the
seed of the policy channel (Windows XP's setup writes HKLM\SYSTEM\WPA\PnP "seed"; until ExWrapper's installer
writes one, set requests are not taken, as on Windows XP Embedded); the renamed functions not yet compared to the
end (pSetupRegistryDelnode, pSetupGetVersionInfoFromImage, pSetupQueryMultiSzValueToArray,
pSetupSetArrayToMultiSzValue, pSetupAddTagToGroupOrderListEntry, pSetupAddMiniIconToList,
pSetupShouldDeviceBeExcluded: Windows XP moved their bodies into new internal functions); the changed ones
(pSetupVerifyFile, pSetupHandleFailedVerification -- Windows XP's adds logging, the application-compatibility
database and Windows File Protection checks --, pSetupInstallStopEx, pSetupGetCurrentDriverSigningPolicy); Windows
XP's new setupapi.log engine (pSetupWriteLogEntry / pSetupWriteLogError, CreateLogContext); and the rest of
Windows XP's additions (the CM_*_Custom_Property and SetupDi*RegistryProperty families, file-queue flags and
counts, SetupUninstallOEMInf, SetupEnumInfSections, SetupGetFileCompressionInfoEx, SetupPrepareQueueForRestore,
SetupDiSetDeviceInterfaceDefault, CMP_GetBlockedDriverInfo, CMP_GetServerSideDeviceInstallFlags,
CM_Is_Version_Available, pSetupInfCacheBuild, pSetupSetNoDriverPrompts); wintrust's CryptCATAdminResolveCatalogPath
as an export of its own.

---

## D. Medium-size user-mode work (no missing primitive; sequenced after the easy set)

Fully implementable on Windows 2000, just larger or needing a careful exact-match
to a native data layout. Not blocked — queued behind the small functions.

- **gdi32 enhanced-metafile record validation** — IsValidEnhMetaRecord,
  IsValidEnhMetaRecordOffExt (bounds/type checks over EMR records). Held pending
  a confirmed parameter signature (the internal validators are undocumented).
- **kernel32 geo tables** — DONE (2026-12-21): Windows XP SP3's geo.nls table and code (see E).
- **ntdll Rtl SList variants** — DONE: RtlInitializeSListHead, RtlInterlockedPush/Pop/
  Flush EntrySList, RtlInterlockedPushListSList, RtlFirstEntrySList, RtlQueryDepthSList
  are implemented and exported by ExNtdll, unified with ExKernel's Interlocked*SList
  logic (one shared lock) rather than duplicated, as planned.
- **CRT console I/O (conio, wide)** — DONE: _putwch, _getwch, _getwche, _ungetwch,
  _cputws, _cgetws, _cwprintf, _cwscanf are implemented in exmsvcrt_conio.c and
  validated W2K == XP (see B10).
- **msvcrt strerror / _wtof** — _wcserror, __wcserror, _wtof: now IMPLEMENTED
  (see the resolved note under B11). Rather than reimplement the CRT message table
  or a correctly-rounded decimal→double parser, the shim forwards to Windows 2000's
  own `strerror` (whose message table is already correct and localized) and `wcstod`
  (whose rounding is already the CRT's), widening the error text through CP_ACP into
  a per-thread buffer. Bit-for-bit identical to native by construction.

### Completed this session (were medium, now implemented and validated)

IPv4 and IPv6 address⇄text (the full Rtl*Ipv4/Ipv6*StringToAddress[Ex] and
AddressToString[Ex] families), window subclassing (SetWindowSubclass /
RemoveWindowSubclass / GetWindowSubclass / DefSubclassProc), the comctl32 MRU
list API (CreateMRUListW / AddMRUStringW / EnumMRUListW / FreeMRUList),
SystemFunction036 (RtlGenRandom via CryptoAPI), Get/SetUserGeoID, the setupapi
string-table API, SHAllocShared shared memory, and the self-contained shell/path
helpers.

### Completed in the hard tier (implemented and comparatively validated W2K==XP)

- **`ntdll` UNICODE_STRING / PEB helpers (5)** — RtlValidateUnicodeString,
  RtlInitUnicodeStringEx, RtlDuplicateUnicodeString, RtlFindCharInUnicodeString,
  RtlGetCurrentPeb, now exported and validated. The `rtl-ustring` comparative
  check caught a latent bug while validating these for the first time:
  RtlDuplicateUnicodeString's NULL_TERMINATE (0x1) and ALLOCATE_NULL (0x2) flag
  constants had been defined swapped, so `flags=1` failed to null-terminate;
  corrected to match the XP decompile and native behavior.
- **`advapi32` CredRenameW/A (2)** — move a stored credential to a new target
  name (read / re-point TargetName / write / delete-old on the Credential
  Manager store built earlier). Validated by the `cred-rename` check.
- **`ntdll` RTL in-memory IStream (16)** — RtlInitMemoryStream + Read / Seek /
  Stat / AddRef / Release / QueryInterface / CopyTo, plus the read-only methods
  (Write / SetSize / Commit / Revert / Lock / Unlock / Clone /
  CopyOutOfProcessMemoryStreamTo) that return E_NOTIMPL on Windows XP too. The
  eight-dword object layout (vtbl, refcount, current/begin/end pointers, release
  hook) and every method's behavior/result code were reverse-engineered from XP
  ntdll; comptest's `rtl-memstream` check attaches a buffer and validates
  read/seek/stat/refcount/notimpl identically W2K==XP.
- **`kernel32` Set/GetDllDirectoryW/A (4)** — the process DLL-directory string.
  SetDllDirectory rejects a ';' with ERROR_INVALID_PARAMETER and stores a
  lock-protected process-global copy (NULL clears it); GetDllDirectory returns
  the chars-copied / required-size per the XP contract. The loader-search side
  effect is out of scope (needs loader hooking); the get/set contract is exact.
  Validated by comptest's `dll-directory` check.
- **`ntdll` self-contained Rtl helpers (8)** — RtlMapSecurityErrorToNtStatus
  (the exact SEC_E_→NTSTATUS switch table from XP, pass-through default),
  RtlGetLastNtStatus (TEB->LastStatusValue at +0x0BF4), RtlGetFrame /
  RtlPushFrame / RtlPopFrame (the per-thread active-frame stack in
  TEB->ActiveFrame at +0x0FB0 — the exact XP offset, verified unused by W2K's
  own ntdll so it is safe to reuse), RtlAddressInSectionTable (PE RVA → on-disk
  file address, composed over W2K's RtlImageRvaToSection) and
  RtlGetNativeSystemInformation (identical to NtQuerySystemInformation on a
  32-bit system, where there is no WOW64 layer). RtlDllShutdownInProgress tracks
  loader shutdown from the DLL_PROCESS_DETACH-with-reserved signal (FALSE for the
  whole time a running app can observe it, as on XP). In `exntdll_rtlmisc.c`,
  validated by comptest's `rtl-misc` and `rtl-frame` checks.
- **`advapi32` ETW session-control (8)** — QueryTrace/StopTrace/UpdateTrace/
  FlushTrace (A+W): see B5. Forwarders to W2K's own ControlTrace with the
  RE-confirmed XP control codes; `etw-trace-control` check.
- **`ntdll` token-open Ex services (4)** — NtOpenProcessTokenEx /
  NtOpenThreadTokenEx (+ their Zw aliases). XP added these as their own system
  calls, which the W2K kernel does not have; the shim honours the identical
  contract on the services W2K does export, opening the token with the W2K base
  service (NtOpenProcessToken / NtOpenThreadToken), with a best-effort stamp of
  the extra HandleAttributes onto the returned handle. In `exntdll_tokenex.c`;
  the `token-open-ex` check validates the two behaviours that are identical
  W2K==XP: a plain TOKEN_QUERY open of the process token succeeds with a usable
  handle, and opening a non-impersonating thread's token yields STATUS_NO_TOKEN.
  The HandleAttributes/OBJ_INHERIT path is NOT asserted: the comparative run
  showed native XP's own NtOpenProcessTokenEx rejects an OBJ_INHERIT request on
  the current-process pseudo-handle, which the shim (built on the W2K base open)
  does not reproduce, so that corner is left as a documented, unasserted
  difference rather than matched blindly. The common attrs==0 usage is exact.


- **Shared printf engine** (`core/exformat.c`) and its wrappers — see B10.
- **`shlwapi` SHRegGetValueW / SHRegGetValueA** — the one-call registry reader.
  Its flag-validation contract was reverse-engineered from native XP with a
  9-combination probe matrix and matched exactly: a type-restriction bit is
  mandatory (ERROR_INVALID_PARAMETER otherwise), RRF_RT_REG_EXPAND_SZ requires
  NOEXPAND-or-an-RT_SZ-fallback, the restriction is tested against the effective
  (post-expansion) type, and the type is reported even on the 1630 mismatch path.
- **`ntdll` RTL AVL generic tables** (10 functions: RtlInitialize / Insert /
  Lookup / Delete / Enumerate / EnumerateWithoutSplaying / GetElement /
  NumberElements / IsEmpty GenericTableAvl, plus RtlEnumerateGenericTableLike-
  ADirectory) — a full height-balanced AVL tree with intrusive successor-splice
  deletion, validated with a 10-key insert / duplicate / dual-enumerator /
  index / multi-delete comparative test. RtlEnumerateGenericTableLikeADirectory
  adds ordered, resumable, deletion-aware enumeration from a start key through a
  caller match predicate (STATUS_SUCCESS accepts, STATUS_NO_MORE_MATCHES scans
  on, any other status halts); the start-key positioning and find-or-parent
  search result codes were taken from the ntdll decompile via REA/Ghidra, and
  the implementation reuses the validated AvlFind / AvlSuccessor primitives. Its
  comparative test covers below-min / exact-hit / between-element positioning,
  the NextFlag advance, internal skip-on-no-match, halt-on-other-status, and
  delete-count cursor invalidation — all matching native XP exactly.
- **`shlwapi` SHCreateStreamOnFileEx** — a full, standalone file-backed IStream
  reimplementation (all 14 IStream methods: QueryInterface/AddRef/Release,
  Read/Write/Seek/SetSize, CopyTo/Commit/Revert, Lock/UnlockRegion, Stat,
  Clone), opened per the STGM access/share/create bits plus the Ex fCreate and
  dwAttributes arguments. Forwarding to W2K's own SHCreateStreamOnFileW was
  tried first and *rejected after comparative testing*: reverse engineering plus
  an isolation probe showed Windows 2000's own file-stream object returns zero
  bytes on a read after a write+seek (its cached length is not updated by Write,
  so Read clamps to the stale size) — a defect Windows XP fixed. The decompile
  of the XP export also confirmed it ignores its pstmTemplate parameter, which
  this implementation likewise ignores. The reimplementation matches native XP
  (create → write → seek(0) → read-back is byte-identical, and the OPEN_ALWAYS
  path works) and, as a side effect, gives Windows 2000 callers a correct
  read-after-write that their own shlwapi lacks.
- **`shlwapi` StrRetToBSTR** — converts a shell STRRET (STRRET_WSTR heap OLE
  string, STRRET_OFFSET ANSI-in-PIDL, or STRRET_CSTR inline ANSI) into an OLE
  Automation BSTR, per the XP contract confirmed by decompilation (WSTR hands
  off to SysAllocString then frees the original with CoTaskMemFree; the ANSI
  forms widen through the system code page; unknown types return E_FAIL;
  allocation failure returns E_OUTOFMEMORY). SysAllocString (oleaut32) and
  CoTaskMemFree (ole32) are resolved on demand, so the module keeps no static
  dependency on either. Comparatively validated (STRRET_CSTR → BSTR length and
  Unicode content identical to native XP).
- **`shlwapi` SHCreateThreadRef / SHReleaseThreadRef** — the shell thread-ref
  pair. SHCreateThreadRef returns a real IUnknown whose AddRef/Release step a
  caller-supplied LONG and which frees itself at zero (QueryInterface answers
  for IUnknown only). SHReleaseThreadRef is the genuine release half of the
  SHCreateThread worker-thread lifecycle: it fetches the thread's stored IUnknown
  from a lazily-allocated dedicated TLS slot and, if present, detaches and
  Releases it (S_OK), else S_FALSE — never a blind return. W2K already runs the
  SHCreateThread lifecycle natively, so on a thread holding no reference both the
  shim and native XP return S_FALSE; providing the export lets XP-era binaries
  that import it by name load and behave identically on W2K. Comparatively
  validated (refcount 1→2→1→0 in the caller's LONG; empty-slot release S_FALSE).

### Scope corrections (verified NOT W2K→XP gaps, so not shipped)

- **`kernel32` timer queues** (CreateTimerQueue, CreateTimerQueueTimer, Change/
  DeleteTimerQueueTimer, DeleteTimerQueue/Ex) — **present on Windows 2000**
  (min client is Windows 2000; kernel32 exports them, forwarding to ntdll's Rtl
  timer-queue). A full worker-thread implementation was written and then removed
  on discovering the W2K test VM resolves them `[NATIVE]`. Lesson reinforced: the
  authoritative gap oracle is the per-DLL name diff in `delta/`/`left/` lists AND
  the live `[SHIM]`/`[NATIVE]` tag the comparative harness prints on W2K — not an
  ad-hoc "have I implemented it yet" probe.


- **`advapi32` RegGetValueW / RegGetValueA** — minimum client is Windows **Vista**
  (Server 2003 on the server side); absent from the XP client oracle. The
  shlwapi twin SHRegGetValue (above) covers the same capability and IS in XP.
- **`shlwapi` SHCreateMemStream** — already present on Windows 2000 as shlwapi
  **ordinal 12** (confirmed in the W2K reference binary). Apps import it by that
  ordinal, which W2K satisfies; it only gained a NAME export in Vista. Lesson:
  the name-based gap lists miss ordinal-only exports, so a candidate must be
  checked against W2K by ordinal as well as by name before implementing.

### Completed via ordinal-forwarding — W2K has the code by ordinal, the shim adds the XP name

A refinement of the SHCreateMemStream lesson: when W2K exports a function only
by ordinal but Windows XP added a NAME for it, an XP-era program that imports it
**by name** still fails to load on W2K even though the implementation is present.
The genuine fix is not to reimplement but to export the XP name from the shim and
route it straight to W2K's own code at the stable ordinal. Shipped this way in
`ExShell` (all validated W2K-shim == XP-native):

- **`shell32` ILCreateFromPath / ILCreateFromPathW** → W2K `shell32.#157`. On XP,
  ordinal 157's address equals that of the named ILCreateFromPathW, so the
  un-suffixed name is the Wide variant; both route there.
- **`shell32` ILCreateFromPathA** — W2K has no ANSI variant at any ordinal, so
  this one is a true reimplementation: widen the path through the system code
  page (ExCoreAnsiToWide, locale-correct) and call the Wide entry, exactly as
  XP's own ILCreateFromPathA does. The comparative test confirms the ANSI and
  Wide calls yield byte-identical PIDLs.
- **`shell32` ILLoadFromStream / ILSaveToStream** → W2K `shell32.#26 / #27`
  (the exact on-stream PIDL format is W2K's own, so a round-trip interoperates).
- **`shell32` OpenRegStream** → W2K `shell32.#85`. Reverse engineering corrected
  a wrong assumption here: the un-suffixed OpenRegStream is the **Wide** entry
  (it tail-calls SHOpenRegStream2W with LPCWSTR), not ANSI as the classic
  signature suggested — the comparative harness caught the ANSI test call
  returning NULL on native XP, and the decompile explained why. The wrapper is a
  transparent pass-through, so it is correct regardless; only the test needed
  Unicode arguments.

- **`comctl32` SetWindowSubclass and 24 more, `shell32` SHRestricted** (2026-12-09): the names
  now go into the augmented system DLL itself -- a name-table entry pointing at the existing
  export, the layout of XP's own DLL -- because programs look them up with GetProcAddress on the
  system DLL, which no shim module reaches (see "Office 2010 looks XP-era functions up at run
  time" below).

Lesson: an ordinal-only presence on W2K is not automatically a "skip" — if the
XP addition is a *name*, forwarding that name to the existing ordinal is a real,
low-risk compatibility win. And confirm a function's A/W identity from the binary
(ordinal RVA equality, or a decompile) rather than from its historical signature.

### Resolved after investigation (first looked unshimmable, now shipped)

- **`kernel32` ConvertFiberToThread** — DONE, as Windows XP's own code over the
  thread state Windows XP keeps (`modules/exkernel/exkernel_fiber.c`; exported
  by the augmented kernel32; validated W2K == XP by `test/fibertest.c`,
  FIBERS.EXE, 11 checks). AnyDesk 9.8.5 imports it statically and stopped at
  start-up on Windows 2000 with "Unresolved Symbol: ConvertFiberToThread".

    * **XP** (kernel32 5.1.2600.5512) marks a converted thread with the TEB
      byte `HasFiberData` (TEB+0xF76). ConvertThreadToFiber (@0x7c82ff06) fills
      the 0x2E4-byte FIBER record from the process heap, points
      `NT_TIB.FiberData` (TEB+0x10) at it and sets the byte. ConvertFiberToThread
      (@0x7c82fec7) tests the byte: clear -> `ERROR_INVALID_PARAMETER`, FALSE;
      set -> clears it and FiberData and frees the record to the process heap.
      DeleteFiber (@0x7c82fe74) of another fiber releases its stack
      (NtFreeVirtualMemory of DeallocationStack) and record; of the thread's
      own fiber it frees the record when the byte is set, then ExitThread(1).
    * **Windows 2000's** ConvertThreadToFiber is the same code without the
      byte, and its DeleteFiber of the own fiber ends the thread without
      freeing. Windows 2000's TEB has the byte (zero, unused by ntoskrnl, ntdll
      and kernel32), and `NT_TIB.FiberData` alone cannot tell: it is a union
      with `NtTib.Version`, 0x1E00 on every new thread of both systems.
    * **So the augmented kernel32 repoints ConvertThreadToFiber and DeleteFiber
      at ExKernel** (KERNEL32_REDIRECTS, originals at ordinals 1139/1140):
      ExKernel's ConvertThreadToFiber calls Windows 2000's and sets the byte;
      DeleteFiber and ConvertFiberToThread are XP's code. No Windows 2000
      system binary imports a fiber function, so only programs reach ExKernel.

  An earlier version (2026-12) decided "is this thread a fiber?" with
  `HeapValidate(GetProcessHeap(), 0, FiberData)` and was never exported: a
  guess at XP's state rather than XP's state. It is gone.

### `ntdll` RtlRandomEx — DONE (exact table extracted; validated W2K == XP)

The returned value is NOT a pure LCG step; native runs a Bays–Durham shuffle
that returns an internal 128-entry table's slot and refills it with the LCG
output, so the sequence depends on the table's initial contents. Those contents
(RtlpRandomExConstantVector) and the selector's initial value
(RtlpRandomExAuxVarY = 0x7775fb16) were extracted from the native ntdll's .data
with the RE tooling and reproduced verbatim. With a fixed seed the first four
outputs now match native exactly on real W2K. (A pure-LCG emulation diverged on
the very first output, which the comparative harness caught — the reason the
exact table is required.)

### Investigated this session and deferred (RE done; not cleanly shimmable as standalone)

These were reverse-engineered and assessed; each is left unshipped for the stated
reason rather than stubbed, so the "shim only what can be faithfully reproduced
and comparatively validated" rule holds.

- **`advapi32` CredReadDomainCredentialsW / CredWriteDomainCredentialsW /
  CredGetTargetInfoW** — route through the LSA credential service over RPC
  (RE: `CredReadDomainCredentialsW` → `CredpConvertTargetInfo` → an RPC read with
  operation code 3). They do not build on this suite's local DPAPI+registry
  credential store, so there is no faithful standalone form; reproducing them
  would mean reimplementing the domain-credential query and the intricate
  target-info name-matching, outside the drop-in model.
- **`advapi32` CredpConvertCredential** — DONE (2026-12-09) with CredpConvertTargetInfo: XP's
  exact one-block layout, conversions and unreadable-memory answers, validated against XP's own
  advapi32 on the target (see "Outlook's and SharePoint Workspace's password prompt").
- **`advapi32` SaferiIsExecutableFileType** — delegates to a policy-list lookup
  (`FUN_77df98ec`) that consults the Software Restriction Policy executable-type
  list; policy-engine-coupled (see B6).
- **`ntdll` RtlGetLengthWithoutLastFullDosOrNtPathElement /
  RtlNtPathNameToDosPathName / RtlAppendPathElement** — all sit on a shared path
  classifier (`FUN_7c920877` → `FUN_7c9149c4`) plus version-specific NT/DOS
  namespace prefix strings held in ntdll's .data; the chain is three helpers deep
  and the prefix data is build-specific, so a standalone reproduction cannot be
  comparatively pinned. Deferred.
- **`ntdll` RtlComputePrivatizedDllName_U** — DONE (shipped in
  `exntdll_privdll.c`; validated W2K == XP). Initially deferred as "path-
  dependent output, not pinnable", but the output IS pinnable: the comparative
  test reads the very same PEB->ProcessParameters->ImagePathName the function
  reads, derives the expected RealName (`<dir>\<base>[.DLL]`) and LocalName
  (`<image path>.Local\<base>[.DLL]`) itself, and compares byte-for-byte, for
  both an input with an extension and one without. Both OSes match exactly.
- **`ntdll` RtlComputeImportTableHash** — maps the target as an image section
  (NtCreateSection/NtMapViewOfSection) and hashes a sorted import list built with
  internal list helpers; section-mapping + undisclosed hash/list internals, deep.
- **`ntdll` RtlFindClearRuns** — correct, but its run-finder is driven by six
  precomputed bit lookup tables in ntdll's .data; faithful reproduction requires
  extracting all six verbatim (cf. RtlRandomEx), deferred as high-effort.
- **`ntdll` RtlGetUnloadEventTrace** — returns a pointer to ntdll's DLL-unload
  trace array. Returning a perpetually-empty array would be a stub (W2K's loader
  does not maintain the trace and this suite does not hook LdrUnloadDll to
  populate it), so it is left unshipped rather than faked.
- **`ntdll` RtlpNotOwnerCriticalSection** — a debug-only assertion helper that is
  a no-op in free builds and raises STATUS_RESOURCE_NOT_OWNED only under the
  critical-section debug flag; negligible standalone value, deferred.
- **`ntdll` activation-context Rtl* family** — NOW SHIPPED (`exntdll_sxs.c`,
  validated W2K == XP; see the dedicated note below). The engine was moved down
  to the ntdll layer and the kernel32 ActCtx API refactored to wrap it, as on XP.
- **`setupapi` SetupGetFileQueueCount** — reads XP-specific file-queue struct
  offsets guarded by an XP signature (0xC78E1098 at +0x9C); a W2K-created queue
  has a different layout, so reading those offsets is unsafe. Would need W2K-side
  queue-layout RE. (Set/GetNonInteractiveMode, which touch only a process-global
  flag bit, WERE shipped and validated.)

### Kernel-dependent, NUMA family (session: kernel-dependent push)

**Superseded on 2026-12-21:** the NUMA classes 0x37 / 0x3C are now answered by Windows 2000's own
NtQuerySystemInformation through ExNtos.sys, as Windows XP's kernel answers them, and the kernel32
functions are XP's code over it (A18); ExNtdll's own NtQuerySystemInformation keeps class 0x49 only.
The history below is kept for the record.

**Shipped** (`exkernel_numa.c`, validated W2K == XP): the single-node NUMA
topology — `GetNumaHighestNodeNumber`, `GetNumaNodeProcessorMask`,
`GetNumaProcessorNode`, `GetNumaAvailableMemoryNode`, and the raw-structure
`GetNumaProcessorMap` / `GetNumaAvailableMemory`. XP implements all of these over
`NtQuerySystemInformation` classes `SystemNumaProcessorMap` (0x37) and
`SystemNumaAvailableMemory` (0x3C), which W2K's kernel does not implement; the
shim computes the identical single-node answer from `GetSystemInfo` /
`GlobalMemoryStatus`, including the `ERROR_INVALID_PARAMETER` failures for an
out-of-range node or an absent/out-of-range processor. (An earlier unexported
draft in `exkernel.c` returned success for those invalid cases; it was replaced.)

**Now shipped** (session: NtQuerySystemInformation foundation + logical-processor
/ NUMA-virtual push; both VMs run `-cpu pentium3 -smp 2`, validated W2K == XP):

- **`ntdll` NtQuerySystemInformation foundation** (`exntdll_sysinfo.c`, exported
  as `NtQuerySystemInformation` / `ZwQuerySystemInformation`) — supplies the
  three W2K-absent classes at the ntdll layer XP implements them in, and passes
  every other class straight through to the genuine W2K ntdll:
  `SystemNumaProcessorMap` (0x37) and `SystemNumaAvailableMemory` (0x3C) return
  the single node 0 owning every processor / all free memory, and
  `SystemLogicalProcessorInformation` (0x49) returns the processor map. Validated
  directly (`nt-numa-sysinfo`: 0x37 / 0x3C / 0x49 / pass-through) W2K == XP.
- **`GetLogicalProcessorInformation`** (`exkernel_logproc.c`) — the faithful XP
  wrapper: it forwards to `NtQuerySystemInformation(SystemLogicalProcessor-
  Information)` in the ExNtdll foundation above (the exact XP architecture —
  kernel32 wraps ntdll), remaps `STATUS_INFO_LENGTH_MISMATCH` →
  `STATUS_BUFFER_TOO_SMALL`, and reports the length-probe contract. The 0x49
  synthesis models the single physical package the emulated/typical W2K machine
  presents: one package, one core (SMT-flagged when it carries >1 logical
  processor), one NUMA node, every record owning the live active-processor set.
  This matches native XP byte-for-byte on the test VM (measured: 3 × 24-byte
  records, no cache records, since the emulated CPU publishes no CPUID cache
  descriptors). (A genuinely multi-socket / multi-core machine would need the
  full CPUID/APIC-ID core+cache enumeration the XP kernel performs; out of scope
  and noted in-source.) Validated (`logical-proc-info`) W2K == XP.
- **`NumaVirtualQueryNode`** (`exkernel_logproc.c`) — walks the process working
  set via `NtQueryVirtualMemory(MemoryWorkingSetInformation)` (a W2K-native
  class), filters the pages overlapping the caller's address ranges, sorts them
  ascending, and emits each as (pageAddress | NUMA-node); node reads back 0 on
  the single-node machine. Validated (`numa-virtquery`: resident pages in range,
  node 0, ascending, correct count) W2K == XP (both count=4).

### SxS activation-context Rtl* family (session: SxS foundation)

**Shipped** (`exntdll_sxs.c`, exported from ExNtdll; validated W2K == XP on both
VMs). XP owns the activation-context engine in ntdll and wraps it from kernel32;
W2K's ntdll has none of it. The engine now lives at the ntdll layer, exactly as
on XP:

- `RtlCreateActivationContext`, `Rtl{AddRef,Release,Zombify}ActivationContext`
  (object lifetime; faithful refcount with XP's pseudo-handle guards and the
  notification-routine contract — object layout refCount@0, flags@4, data@8,
  notifyRoutine@0xC, notifyContext@0x10, matching XP),
- `Rtl{Activate,Deactivate}ActivationContext`, `RtlGetActiveActivationContext`,
  `RtlIsActivationContextActive` (the per-thread activation stack; held in a
  lazily-allocated TLS slot because the W2K TEB has no activation-stack field,
  behaviour identical),
- `RtlQueryInformationActivationContext` (basic-information class in full),
- `RtlFindActivationContextSection{String,Guid}` (section lookups).

`exsxs.c` (the kernel32 Act* API) was refactored to compile the manifest into
activation-context data and then delegate every lifetime / activation / query /
find operation to this one ntdll engine — so kernel32 and ntdll share one object
model and one activation stack, as on XP. The previously-validated kernel32
ActCtx lifecycle still passes unchanged (now via delegation), and the Rtl* family
is validated directly (`Rtl activation ctx`: activate / isactive / getactive /
find / deactivate, W2K == XP). ExWrapper models the compiled manifest as a parsed
entry list rather than XP's byte-exact binary `ACTIVATION_CONTEXT_DATA` blob; the
observable API behaviour is identical. (The loader integration that makes
`CreateProcess` / `LoadLibrary` consult activation contexts is the next section.)

### Side-by-Side in the Windows 2000 image loader (2026-12-08)

An XP program's DLLs are resolved through activation contexts: CreateProcess builds the
process default context from the application manifest and the loader resolves the
executable's imports through it; the loader activates each DLL's own manifest
(resource 2) while it resolves that DLL's imports; LoadLibrary of a bare name consults
the active context. Windows 2000's loader knows none of it, so every program whose
runtime lives in WinSxS -- every Office 2010 application, and Office's WMI provider
`OSPPWMI.DLL` (hosted by winmgmt) -- failed with "MSVCR90.dll was not found". The layer
that adds it, from XP's behaviour (kernel32/ntdll/sxs of XP SP3 reverse-engineered):

- **The store** (`exsxs_store.c`), as XP's sxs.dll resolves an identity: publisher
  policy first (`WinSxS\Policies\...\<version>.policy`, the newest file's
  `bindingRedirect` moves a requested version to the serviced one), then shared
  assemblies in `<Windows directory>\WinSxS\<arch>_<name>_<token>_<version>_<language>_<hash>\`
  confirmed by `WinSxS\Manifests\<same>.manifest` -- the layout the Visual C++ merge
  modules write when Office installs on an XP-version system -- and private
  assemblies beside the application. The Windows directory is read from the running
  system (never a fixed drive or folder name); identity fields are validated before
  they become path parts; results are cached per process. Language-specific
  assemblies (`language="*"` probing) are not resolved yet: the neutral `x-ww` ones
  are, which is what Office's runtimes are.
- **The reader** (`exsxs_image.c`): PE headers, import directories and RT_MANIFEST
  resources read from the file, bounds-checked against every header field
  (fuzzed on the host: 1500 PE + 600 manifest cases).
- **The process default** (`exsxs.c`): built on first need in each process from the
  image path in the PEB -- an external `<exe>.manifest` wins over resource id 1, the
  only id CreateProcess honours (`LdrFindCreateProcessManifest`); the DLL prober uses
  id 2. Publication is lock-free (no loader lock is taken), so it is safe from any
  loader callback.
- **The loader integration** (`exsxs_loader.c`), at the two points XP does it, by
  interposing on two calls in kernel32's import table (in memory, no file changed):
  `RtlCreateProcessParameters` (CreateProcess: the child's application context is
  built, its static import graph walked through it, and the side-by-side directories
  it needs are prepended to the child's initial DLL search path -- before any code of
  the child runs), and `LdrLoadDll` (LoadLibrary: a bare name is redirected through
  the active context, the DLL's own manifest and import graph are walked, and the
  assembly directories prepended to the search path; the SetDllDirectory directory is
  composed in as XP SP1 does). Started in every process by ExCompat
  (`ExKernelSxsInitializeProcess`), the session-critical processes excepted.
- **Windows 2000 adaptations, stated plainly**: a context's redirections become search
  directories (an assembly directory holds only that assembly's files, so nothing
  else is shadowed); one module per base name per process (two versions of one
  assembly cannot both load -- publisher policy normally binds one); an assembly that
  is not installed never fails a load (XP refuses the process with "the application
  configuration is incorrect"; here the search proceeds and a genuinely missing DLL
  is reported by the loader as usual).
- **The Visual C++ 2005/2008 runtime check.** msvcr80/msvcr90's DllMain
  (`_check_manifest`, R6034 "an application has made an attempt to load the C runtime
  library incorrectly") looks up `FindActCtxSectionStringW` in **kernel32**: when the
  name resolves, a runtime loaded from outside WinSxS -- system32, where the Visual C++
  redistributables install the runtimes on Windows 2000 -- refuses to start. kernel32
  therefore deliberately does **not** export `FindActCtxSectionStringW/A`
  (`tools/augment_sysrepl_office.py` enforces it); ExKernel implements and exports
  both, and the loader integration does not depend on them.

- **The system default activation context** (2026-12-08). XP gives every process a
  second implicit context besides the process default: the Windows subsystem
  (basesrv.dll, `BaseSrvSxsDoSystemDefaultActivationContext`) builds it from one
  identity -- in XP SP3, `Microsoft.Windows.SystemCompatible, version="5.1.2600.2000",
  type="win32", publicKeyToken="6595b64144ccf1df", processorArchitecture="x86"`
  (the string in XP SP3 basesrv.dll) -- resolved in the store like any other, and keeps
  it in `PEB->SystemDefaultActivationContextData` (PEB+0x200). That assembly is a
  manifest alone (no files, so no store directory -- only its `WinSxS\Manifests` entry);
  it depends on GDI+ (`Microsoft.Windows.GdiPlus` 1.0.0.0, which XP's publisher policy
  binds to the serviced 1.0.2600.5512) and, optionally, the RTC networking assemblies.
  XP SP3 ntdll's section-search state machine (behind
  `RtlFindActivationContextSectionString`, disassembled: depth 0 = the TEB's active frame
  when its context has data, 1 -> the process default at PEB+0x1F8, 2 -> the system
  default at PEB+0x200, 3 -> SXS_SECTION_NOT_FOUND) walks **active frame -> process default
  -> system default**, so a program with no manifest -- or one that never mentions GDI+,
  like Office 2010's **GROOVE.EXE**, which imports `gdiplus.dll` -- loads GDI+ out of WinSxS:
  XP has no gdiplus.dll in system32 at all. ExWrapper now does the same:
  - the store resolves manifest-only assemblies from `WinSxS\Manifests` (an assembly
    whose manifest lists files is still installed only together with its directory);
  - ExKernel builds the system default from XP SP3's exact identity the first time a
    lookup reaches it (lazily: a process whose lookups all hit earlier never pays) and
    hands it to the ExNtdll engine (`ExNtdllSet/GetSystemDefaultActivationContext`);
  - the engine's `RtlFindActivationContextSectionString/Guid` walk the three contexts in
    XP's order; kernel32's `FindActCtxSectionString*` retry once after building it when
    it was not settled before the lookup began; the loader integration redirects bare
    names, plans a DLL's import graph and plans a child's import graph through all three
    (a child's process default is its application context, its system default the same
    as the parent's, since both come from the one store) -- so CreateProcess of
    GROOVE.EXE gives the child the GDI+ directory on its initial DLL search path.
  - Model note: XP keeps both defaults as bare data and reports a hit in one of them with
    `hActCtx = NULL`; the engine keeps them as ordinary context objects and returns that
    object (referenced, as for any hit), which every Act* routine accepts where XP accepts
    NULL.
- **The store root is `%SystemRoot%\WinSxS`**, as XP SP3's sxs.dll names it: the shared
  Windows directory (`GetSystemWindowsDirectoryW`, which Windows 2000 exports), not
  `GetWindowsDirectory`, which under Terminal Services names a user's private Windows
  folder. (ExKernel's own `GetSystemWindowsDirectoryW/A` exports, which used to return the
  per-user directory, now delegate to Windows 2000's genuine ones.)
- **Where GDI+ comes from.** The assemblies are Microsoft's files, so ExWrapper does not
  ship them: `tools/xp_winsxs_payload.py` lays them out from the user's own XP SP3 media (CD
  image, CD folder or an XP SP3 WinSxS folder) under XP SP3's exact store names -- read from
  an installed XP SP3 (its WinSxS and its `SideBySide\Installations` records:
  `..._GdiPlus_..._1.0.0.0_x-ww_8d353f13`, `..._1.0.2600.5512_x-ww_dfb54e0c`,
  `x86_policy.1.0...GdiPlus..._x-ww_4e8510ac`, `..._SystemCompatible_..._5.1.0.0_x-ww_fc342b0b`,
  `..._5.1.2600.2000_x-ww_bcc9a281`, `x86_policy.5.1...SystemCompatible..._x-ww_a0111510`) --
  byte-for-byte the files XP SP3 Setup installs (it copies `I386\ASMS` unchanged). The
  package carries them in `winsxs\`; the installer mirrors that tree into the store, keeps
  any file already there, records what it added and the uninstaller removes exactly that.

Host suite: `test/host/exsxs_hosttest.py` (parser, resolver, policy, closure,
application context, image reader fuzz, planner, process default, CreateActCtx,
LoadLibrary and child-process composition, the system default and XP's three-context
walk with XP SP3's real GDI+/SystemCompatible layout, a Windows directory elsewhere than
C:\WINNT; 196 checks, more with the real Office binaries via `OFFICE_PE_DIR`), driving
the real `exsxs*.c` sources under ASan/UBSan.

### XP service accounts: LocalService / NetworkService (session: service accounts)

**2026-12-01 — packaged into a one-shot installer and verified end-to-end.** `vm/spp-base-install.sh`
now establishes the entire base on the image (production shims + all `Ex*` modules + setup tools +
the canonical per-boot bring-up `C:\SPPUP.BAT`) and self-verifies. A new one-shot tool
`test/sppbase.c` (SPPBASE.EXE) drives the idempotent ExAdvapi entry points —
`ExRegisterServiceAccounts`, `ExMountServiceAccountHives` (newly exported; `exadvapi.def` ordinal
28), `ExRewriteAccountServicesToDotForm` — without the blocking watcher. Verified on a clean boot:
`svctok OSPPSVC.EXE` reports the live process token is **S-1-5-20 (NetworkService CONFIRMED)**, and
`svcprobe` reaches RUNNING under both `.\NetworkService` and `.\LocalService`. Persistence model:
shims, `SeServiceLogonRight`, `ProfileList` and the `osppsvc` registration (`StartName=.\NetworkService`)
persist across reboot; the loader-gate relax + ObjectName watcher + account/hive registration are
per-boot, so the bring-up re-creates and starts `osppsvc` each boot (a persisted `.\NetworkService`
service started cold does **not** come up — it must be re-created by MKOSPPSV with the watcher live).
(Fixed a display-only bug in `svctok`'s SID formatter that mis-printed the NT identifier authority
as `0` → `S-1-0-20`; the token comparison was always correct.) One known limit: only one service
per built-in account can hold its logon session at a time (a second concurrent `.\NetworkService`
service gets 1069) — not a blocker for Office, which needs only `osppsvc`.

**Shipped** (`exadvapi_sid.c`, `exadvapi_svcacct.c`, `exadvapi_svctoken.c`, and the
`modules/exsvcauth/` LSA authentication package; validated W2K == XP, both VMs
97/97, 0 FAIL). Windows XP added two built-in low-privilege service identities
Windows 2000 does not present: LocalService (S-1-5-19) and NetworkService
(S-1-5-20). What W2K was missing, precisely (measured, not assumed):

- **Building the SIDs** was *not* actually missing -- W2K's own
  `CreateWellKnownSid` already handles `WinLocalServiceSid`/`WinNetworkServiceSid`
  (the comparative probe found native support on W2K). ExAdvapi nonetheless ships
  a complete, self-contained `CreateWellKnownSid` / `IsWellKnownSid` covering the
  full XP `WELL_KNOWN_SID_TYPE` range (0-55), built straight from the fixed
  well-known-SID specification; the test exercises the ExAdvapi table directly and
  cross-checks it byte-for-byte against native for the service SIDs.
- **Resolving them by name WAS missing**: W2K's LSA does not know S-1-5-19/20, so
  native `LookupAccountSid` returns ERROR_NONE_MAPPED for them (the comparative run
  confirms it -- the check runs `[SHIM]` on W2K, `[NATIVE]` on XP). ExAdvapi's
  `LookupAccountSid{W,A}` / `LookupAccountName{W,A}` answer the two accounts
  (NT AUTHORITY\LOCAL SERVICE / NETWORK SERVICE, SidTypeWellKnownGroup) and forward
  every other account to the real advapi32. **(2026-12-22:** until then only callers of
  ExAdvapi's own exports reached them; the augmented advapi32 now repoints the four names
  and LsaLookupSids at them, with Windows XP's short names and buffer sizes -- E5.)
- **The registry footprint WAS missing**: a fresh W2K `ProfileList` has only
  S-1-5-18. `ExRegisterServiceAccounts` writes the S-1-5-19/20 keys with a
  REG_EXPAND_SZ `ProfileImagePath` of XP's form -- the system's own
  `ProfileList\ProfilesDirectory` value (unexpanded) + `\LocalService` /
  `\NetworkService`; on an English system that is exactly the value measured on
  native XP, `%SystemDrive%\Documents and Settings\{LocalService,NetworkService}`
  -- the account SID/Flags/State values, and creates the profile directories, so
  the accounts appear in the W2K registry exactly as on XP. Idempotent.
  **(2026-12-22:** the profile folders, the hives' security and the per-user classes
  hives are now made and loaded as Windows XP's userenv makes them -- B30.)
  **(2026-12-07 locale fix:** this path used to be written as the fixed English
  string while the hive was created under the system's real profiles directory --
  on a language edition whose profiles folder is localized, or with a relocated
  profiles directory, `ProfileImagePath` pointed at a folder that does not exist.
  Both now derive from the same registry value.)
- **Open (2026-12-07):** on every start of `osppsvc` (NetworkService) the Service
  Control Manager logs System event **7005** "The LoadUserProfile call failed ...
  The system cannot find the file specified." The service starts and runs
  normally (its HKCU is the hive the account host mounted), so this is not
  blocking, but it is not XP-clean. userenv's verbose log
  (`HKLM\...\Winlogon\UserEnvDebugLevel = 0x10002` →
  `%SystemRoot%\Debug\UserMode\userenv.log`, collected by the acceptance run)
  will name the missing file/value; W2K's userenv reads `RefCount`,
  `CentralProfile`, `ProfileLoadTimeLow/High`, `State`, `Flags` and
  `UserPreference` from the ProfileList key, of which the registration writes only
  `State`/`Flags`. **No longer seen (2026-12-09):** the System event log of upgrade
  acceptance run #26, exported after `OSPP.VBS /dstatus` and every Office application
  had started osppsvc, holds no 7005 -- the service runs under the ExWrapper Service
  Account Host, and both accounts' ProfileList entries now carry `RefCount`,
  `CentralProfile` and `ProfileLoadTimeLow/High` (userenv writes them once a profile
  has been loaded).

- **The access token WAS missing**, and is now shipped (`exadvapi_svctoken.c`):
  `ExCreateServiceAccountToken` is the LSA-equivalent token factory. It assembles
  the exact LocalService/NetworkService primary token -- user SID, the well-known
  service logon LUID (0x3e5 / 0x3e4), the Everyone / BUILTIN\Users /
  NT AUTHORITY\SERVICE / Authenticated Users / LOCAL / logon-SID group set, the XP
  privilege set (SeChangeNotify / SeImpersonate / SeCreateGlobal enabled,
  SeAssignPrimaryToken / SeAudit present), owner, primary group, default DACL and
  source -- and calls NtCreateToken (which W2K's ntdll exports). Everything is
  SIDs / LUIDs / programmatic privilege names, so the token is identical on every
  language. `ExQueryServiceAccountTokenLayout` exposes the composition without
  needing any privilege; validation confirms the composition and that
  NtCreateToken accepts every structure (it reaches its LSA-level gates:
  STATUS_NO_SUCH_LOGON_SESSION / STATUS_PRIVILEGE_NOT_HELD), W2K == XP.

The **logon session** -- the layer that genuinely cannot be forged by a user-mode
API shim -- is now delivered the supported way, as a real LSA authentication
package (`modules/exsvcauth/`, **ExW2kSvc.dll**; validated W2K == XP, both VMs
97/97). NtCreateToken requires the account's logon session to already exist and the
caller to hold SeCreateTokenPrivilege -- both are LSA responsibilities. Rather than
forge either from user mode (which cannot be done safely, and which the
no-fake-success rule forbids), ExW2kSvc is a genuine LSA authentication package: a
DLL lsass loads at boot that implements the classic AP contract
(LsaApInitializePackage / LsaApLogonUser / LsaApCallPackage / LsaApLogonTerminated).
Running inside lsass with LSA's own privileges, it establishes the LocalService /
NetworkService logon session through the dispatch table's `CreateLogonSession` and
returns the `LSA_TOKEN_INFORMATION_V1` that LSA itself mints into the token. The
token contents are built from fixed well-known SIDs and privilege LUIDs only -- no
LookupPrivilegeValue, so the package never re-enters the LSA it runs inside and
behaves identically on every localized build. It is hardened for in-lsass execution
(every OUT parameter normalized before use, every pointer and length validated, the
credential blob read only within its validated length, reentrant with no shared
mutable state after init, and every allocation released on every error path -- the
no-leak-on-error property is asserted directly by the comparative test). The
caller-side helpers `ExRegisterServiceAuthPackage` (idempotently registers the
package under HKLM\...\Lsa\Authentication Packages) and `ExLogonServiceAccount`
(drives LsaLogonUser through it) complete the path; the genuine SeTcbPrivilege
requirement for the trusted LSA connection is surfaced, never faked. Because the
package imports only kernel32 + advapi32, it loads standalone inside lsass without
the rest of the suite present.

The AP ABI was verified against the real W2K binaries by reverse engineering, not
just the documented contract. W2K `msv1_0.dll`'s own `LsaApInitializePackage`
consumes the dispatch table as an eleven-entry pointer array and saves entry [5] as
a code pointer that it then calls to allocate heap (e.g. `(*dispatch[5])(0x26)` for
its 38-byte package-name buffer) -- so `AllocateLsaHeap` is dispatch index [5],
byte-for-byte matching this package's `EXS_LSA_DISPATCH_TABLE` (CreateLogonSession
[0], DeleteLogonSession [1], AllocateLsaHeap [5], FreeLsaHeap [6]); the five-argument
init signature and the 8-byte `LSA_STRING` name return match msv1_0's as well. And
W2K `lsasrv.dll` contains the ASCII entry-point names it resolves by
GetProcAddress -- including the classic `LsaApLogonUser` alongside `LsaApInitialize-
Package` / `LsaApCallPackage` / `LsaApLogonTerminated` -- the exact four names this
package exports, so W2K lsass will load and call it (the classic `LsaApLogonUser` is
the supported lower-version entry point when a package exports neither Ex nor Ex2).
This closes the one ABI assumption a mock LSA harness cannot check.

Two things sit above this layer. The first is purely operational: the package must
be registered (`ExRegisterServiceAuthPackage`) and lsass restarted (a reboot) for
lsass to load it, after which any SeTcb-privileged host can obtain a LocalService /
NetworkService token through it.

The second is the Service Control Manager wiring -- and reverse engineering of
services.exe shows precisely why that last link cannot be a user-mode shim. On XP,
services.exe itself recognizes the "NT AUTHORITY\" account prefix and logs these
accounts on with a passwordless `LogonUserExW` service logon (the "LogonUserExW" and
"NT AUTHORITY" strings and the account-classification routine are all present in XP
services.exe). Windows 2000 services.exe has none of it: it contains no
"LocalService" / "NetworkService" / "NT AUTHORITY" strings and no LogonUser reference
at all -- it knows only LocalSystem (launched with its own token) and password-backed
accounts (whose password it stores as an "_SC_<service>" LSA secret and consumes at
start, in the config path that canonicalizes the account against "LocalSystem"). So a
stock W2K SCM handed a service configured for "NT AUTHORITY\LocalService" has no code
path to log it on without a password; that logic lives inside the signed services.exe
binary, with no hook a drop-in DLL can reach.

**UPDATE (SOLVED for registration -- the stock SCM now *accepts* these accounts
without any services.exe patch).** The claim above conflated two steps. *Logging the
account on* to START a service is indeed internal to services.exe (addressed by the
ExSvcHost bridge below). But *validating a service's StartName account at
registration* -- the step that actually fails Office 2010's osppsvc install with
ERROR_INVALID_SERVICE_ACCOUNT (1057) / MSI 1923 -- is NOT internal: reverse
engineering the image's own services.exe shows its ScLookupServiceAccount resolves the
StartName by calling `advapi32!LsaLookupNames` (an import, IAT thunk -> slot), and
raises 1057 only when that returns STATUS_NONE_MAPPED. W2K's LSA does not know
S-1-5-19 / S-1-5-20, so the stock lookup fails; but the lookup is an advapi32 export,
which a shim CAN reach. This session augments advapi32 to redirect `LsaLookupNames`
to `ExAdvapi.LsaLookupNames`, which answers LocalService -> S-1-5-19 and
NetworkService -> S-1-5-20 (`SidTypeWellKnownGroup`) itself and forwards every other
name to the untouched original. The stock, unpatched services.exe then registers a
service under either account. Verified live for BOTH accounts (CreateServiceW with
StartName "NT AUTHORITY\LocalService" and "NT AUTHORITY\NetworkService" both succeed).

Two Windows-2000-loader subtleties had to be solved for the forwarder to actually
reach the *bound* SCM (both fixed in tools/extend_pe_exports.py + augment_advapi32.py,
and both are general lessons for augmenting any W2K KnownDLL that system binaries bind
to):
  1. **Bound imports.** W2K's services.exe carries a bound-import table: a pre-snapped
     IAT plus each imported DLL's build TimeDateStamp. The loader trusts that
     pre-snapped IAT verbatim -- never reading the export table, so never seeing the
     forwarder -- whenever the DLL's actual TimeDateStamp still matches. The augmented
     advapi32 must therefore carry a *changed* TimeDateStamp (bumped by one), which
     invalidates the stale binding and makes the loader re-snap advapi32's imports by
     name, exactly as a real hotfix would. Without this the SCM kept calling the
     original LsaLookupNames and the forwarder was dead on arrival.
  2. **Import hints.** The original (pre-bound) services.exe, and other native W2K
     binaries, import advapi32 functions with a compiled-in hint (the export-name-table
     index). Publishing a *named* alias for the preserved original re-sorts that table
     and shifts every later name's index, invalidating those hints; the early-boot
     loader trusts a hint and mis-resolves. The preserved original is therefore
     published as an ORDINAL-ONLY alias (fixed ordinal 1000, no name), leaving the
     name table -- and every hint -- byte-for-byte unchanged.

System File Protection does not guard the result on this image (the augmented advapi32,
like the augmented kernel32, survives reboot), and the augmentation is language-
independent: it touches only advapi32's export table and timestamp, not any localized
string, so it is correct on every W2K language.

The foundation this session ships brings XP's behaviour to W2K at the exact layer
XP uses -- LogonUser. ExAdvapi now implements `LogonUserW` / `LogonUserA` /
`LogonUserExW` / `LogonUserExA` (plus the privilege-free, locale-aware recognizer
`ExIsServiceAccountNameW`): a call that names LocalService / NetworkService is logged
on passwordlessly through the ExW2kSvc package exactly as XP's LSA does it, and every
other account is forwarded verbatim to the real advapi32. (The Ex variants do not
exist on W2K's advapi32 -- they are XP additions -- so they are resolved dynamically
and emulated through LogonUserW/A, which keeps ExAdvapi loading on bare W2K; this was
caught by the comparative test, which is why both VMs are run and not just XP.) A
program that calls LogonUser the XP way therefore gets the XP result on Windows 2000.

Above that foundation, the user-mode-completable path is a LocalSystem bridge, and
this session ships it as a real service: **ExSvcHost.exe**. The W2K SCM starts it
as an ordinary LocalSystem auto-start service (a configuration it fully supports),
and it launches the configured targets under LocalService / NetworkService via
`ExRunAsServiceAccount` (ExW2kSvc.dll) -- which obtains the account token through the
LSA package and launches each program with CreateProcessAsUserW. The privileges this
needs (SeTcbPrivilege for the trusted LSA connection; SeAssignPrimaryToken /
SeIncreaseQuota for the launch) are exactly the ones the SCM itself holds, and are
surfaced as genuine failures, never faked -- no process is reported started unless
CreateProcessAsUserW actually succeeds.

ExSvcHost.exe is a thin SCM shell (StartServiceCtrlDispatcher / a control handler /
orderly child teardown on Stop); its logic -- the registry configuration model
(`HKLM\SOFTWARE\ExWrapper\ServiceAccountHost`), the launch loop, and the install /
uninstall of the LocalSystem service plus LSA-package registration -- lives in
ExAdvapi's `ExServiceAccountHost*` / `ExInstall|UninstallServiceAccountHostW`
functions, which are independently validated by the comparative test. The EXE imports
only W2K-available service and kernel APIs (each one audited against the real W2K
export tables, the lesson from the XP-only LogonUserEx trap that the comparative test
caught), so it loads on bare W2K. A richer bridge could additionally proxy the SCM
control messages so a launched program is itself a fully SCM-managed service, and load
the account profile / build a per-account environment block; those are noted as
enhancements above this host.

This session thus delivers the identities' SID, name, registry presence, the exact
token, the logon-session establishment through the supported LSA mechanism, the
XP-style LogonUser recognition that logs them on, the launch primitive, and the
LocalSystem bridge service that runs work under them end to end -- all without
touching services.exe. The one genuinely-blocked piece -- teaching the stock, signed
W2K services.exe to launch an *arbitrary existing* service under these accounts
directly from its own ObjectName -- is documented here with the RE evidence for why
it is not completable as a user-mode shim; the bridge service achieves the same
capability (running work as these accounts) without needing it.

**UPDATE (SOLVED -- the stock SCM now starts the *actual* osppsvc service as the
real S-1-5-20, no bridge and no services.exe patch).** The "blocked" framing assumed
the only forms of an account ObjectName were `LocalSystem` and `NT AUTHORITY\<account>`,
and that the latter is what fails. Re-RE of the W2K SCM start path shows *why* it fails
and the way through: given `NT AUTHORITY\NetworkService`, `ScGetAccountDomainInfo`
treats the `NT AUTHORITY` domain prefix as a remote/trusted domain and injects an
implicit **Net Logon** service dependency; Net Logon is not running, so the start is
refused before any logon is attempted. The *same* account written in the local form
`.\NetworkService` takes the SCM's local-account path, which resolves the name through
the (already shimmed) `LsaLookupNames` → S-1-5-20 and logs it on through the ExW2kSvc
package -- no Net Logon dependency, no password. So the fix is not to patch services.exe
but to present the ObjectName in the form the stock SCM already handles.

**ExSvcAcctd.exe** does exactly this: after `ExRegisterServiceAccounts()` (ProfileList
footprint + `SeServiceLogonRight`), `ExWatchServiceAccountNames()` watches the service
database and rewrites any account-service `ObjectName` from `NT AUTHORITY\<account>`
to `.\<account>` when it appears. (A watcher alone races with a program that registers a
service and starts it at once, and Windows 2000's service controller keeps the Net Logon dependency it adds at a
first start; since 2026-12-23 advapi32's CreateService, ChangeServiceConfig and StartService write the ".\" form
before the controller can start the service -- B33.)
Office 2010's `osppsvc`, registered by its MSI as `NT AUTHORITY\NetworkService`, is
converted to `.\NetworkService` and the stock SCM then starts the real service under
the genuine **S-1-5-20** token minted by ExW2kSvc. Verified live: `osppsvc` runs as
NETWORK SERVICE and answers SPP RPC. The ExSvcHost bridge remains useful for launching
*arbitrary* programs as these accounts, but the headline service no longer needs it.

### Kernel-dependent: firmware-environment (DONE) and the genuinely-blocked rest

**Shipped** (`exkernel_firmware.c`, validated W2K == XP on both VMs):
`Get/SetFirmwareEnvironmentVariableW/A`. XP wraps `Nt{Query,Set}System-
EnvironmentValueEx`, which Windows XP's x86 kernel answers STATUS_NOT_IMPLEMENTED
(ntoskrnl 00571AC0) -- so native XP fails these with ERROR_INVALID_FUNCTION
(observed `leGet=0x1` on XP-native). Since 2026-12-21 the augmented ntdll exports
both services with that answer and kernel32's four functions are XP's code over
them (A4), published by kernel32 (E1).

**Genuinely blocked (no faithful standalone form):**
- **Raw Input** (`GetRawInputData`, `GetRawInputDeviceList`,
  `RegisterRawInputDevices`, `GetRawInputDeviceInfoW/A`, `DefRawInputProc`, …) --
  the raw-input subsystem is a Win32k/kernel facility introduced in XP; W2K's
  kernel has nothing equivalent and the device handles are kernel objects that
  do not exist, so there is no correct user-mode synthesis. Impossible, not
  merely hard.
- **Debug objects** (`NtCreateDebugObject`, `DbgUiConnectToDbg`,
  `DbgUiWaitStateChange`, `DbgUiContinue`, …) -- XP's debugging infrastructure is
  built on a new kernel object type; W2K uses the older LPC debug-port model with
  a different, incompatible user-mode surface. Not shimmable as drop-ins.
- **Boot-entry / NVRAM configuration** (`NtAddBootEntry`,
  `NtEnumerateBootEntries`, `NtQueryBootEntryOrder`, `NtSetBootOptions`, …) --
  firmware boot configuration; on BIOS these are unsupported and would only ever
  return an error. They are obscure internals no application calls on W2K, so
  shipping error-only versions would be padding rather than useful behaviour;
  intentionally not shimmed.
  (`GetLogicalProcessorInformation` was previously listed here as blocked on the
  kernel's CPUID-to-topology computation; once both VMs ran the same CPU the
  single-package topology proved reproducible byte-for-byte, so it is now
  shipped — see the NUMA-family section above.)

### Office 2010 applications on Windows 2000: start-up (2026-12-08)

With the install complete (run #5), every Office 2010 application was started on the
installed machine by `test/officesmoke.c` (OFFSMOKE.EXE, one screenshot each) and every
failure was traced to its root on the guest with `harness/dbg_msgbox_stack.py` (QEMU gdb
stub: return-address breakpoints, first-chance exception capture through
`KiUserExceptionDispatcher`, the message box's call stack) and the XP SP3 binaries
disassembled for comparison. Findings and fixes, each implemented from XP's behaviour:

- **MSO.DLL's version gate: "The operating system is not presently configured to run this
  application".** MSO.DLL 14.0.4734's DllMain calls an internal check (0x3900531F ->
  0x39005462) that reads `GetVersionExW` and refuses anything below 5.1 (`cmp eax,0x50001`
  on `(major<<16)+minor`, platform 2): DllMain returns FALSE, so every application stops,
  and delay-loaders of MSO see 0xC06D007E. MSO is loaded by every Office program, so each
  needs to see Windows XP -- but only Office 2010's: the same file names belong to other
  Office releases that run on Windows 2000 as they are. **ExCompat's per-image entries
  gained a product qualifier**: `5.1.2600.3 product=14` applies only when the image's
  `VS_FIXEDFILEINFO.dwProductVersionMS >> 16` is 14 (read from the mapped image of the
  running process, or of a child through `ReadProcessMemory` before its first instruction;
  `exc_imageversion.c`, bounds-checked and fuzzed on the host:
  `test/host/imageversion_hosttest.py`). `ExCompatCfg /preset office2010` writes that entry
  for the 36 Office 2010 programs (keeping any entry the administrator saved;
  `/unpreset office2010` removes only exact matches), and the installer runs it.
- **SharePoint Workspace (GROOVE.EXE): gdiplus.dll not found.** XP has no gdiplus.dll in
  system32; GROOVE.EXE imports it and gets it from WinSxS through the system default
  activation context. Implemented (see "Side-by-Side in the Windows 2000 image loader"
  above, the system default bullet), plus the XP SP3 GDI+ assemblies from the user's own
  media (`tools/xp_winsxs_payload.py` -> package `winsxs\` -> installer).
- **InfoPath: access violation at address 0.** MSO.DLL resolves optional kernel32 entry
  points at run time into a 16-slot table (0x39FFBC48, names at 0x393B1CC0) and calls some of
  them without a NULL test, because every Windows it supports exports them. Slot 14 (+0x38)
  is `SetThreadUILanguage`, absent from Windows 2000: IPEDITOR.DLL -> MSO ordinal 8730 ->
  `jmp [table+0x38]` -> EIP 0. **ExKernel now implements `SetThreadUILanguage`** as XP SP3
  kernel32 5.1.2600.5512 does (`exkernel_uilanguage.c`): the argument is ignored (the XP
  SDK says so); it picks the user's UI language when the console's output code page is
  both one of the system locale's code pages and one of that language's, the system
  language is not one a console cannot render (Arabic, Hebrew, Thai, Vietnamese) and a
  console exists, else US English; sets the thread locale to it and returns it (the thread
  locale if that fails). Every input is the running system's own locale data, so each
  language edition answers as XP does. Forwarded from the augmented kernel32.
- **Memory resource notifications.** FrontPage's FPSRVUTL.DLL imports, and MSO.DLL resolves
  into the same table, `CreateMemoryResourceNotification` / `QueryMemoryResourceNotification`.
  On XP they open the kernel memory manager's `\KernelObjects\LowMemoryCondition` /
  `HighMemoryCondition` notification events (XP SP3 kernel32: `NtOpenEvent(SYNCHRONIZE |
  EVENT_QUERY_STATE)`, any other type -> ERROR_INVALID_PARAMETER; the query is
  `NtQueryEvent(EventBasicInformation)`, state = signalled). Windows 2000's kernel has no
  such events, so **ExSvcHost keeps them** (`exsvchost_memcond.c`): two notification events
  in the global namespace (`include/exmemcond.h`; DACL: Everyone SYNCHRONIZE |
  QUERY_STATE, SYSTEM/Administrators all access), updated every second from the available
  physical memory with XP SP3's `MiInitializeMemoryEvents` thresholds (in pages: 800 up to
  128 MB of RAM; 800 + (pages - 32768) / 32 up to 1 GB; 8192 + (pages - 262144) / 128 above;
  capped at 16384; high = 3 x low; the registry `LowMemoryThreshold` / `HighMemoryThreshold`
  overrides in MB), and ExKernel's two functions (`exkernel_memnotify.c`) open and read
  them exactly as XP's do. Without the service the open fails as for a missing object.
- **The Shell Item.** GROOVEEX.DLL (the SharePoint Workspace shell extension, which any
  process that shows shell icons loads -- Word included) and OUTLOOK.EXE import
  `SHCreateShellItem`; MSOXEV.DLL and ONMAIN.DLL (OneNote) import shell32 **ordinal 743**,
  which is `SHCreateFileExtractIconW` on XP. **ExShell now implements XP's Shell Item**
  (`exshell_item.c`): `IShellItem` (BindToHandler for every XP BHID -- SFObject,
  SFUIObject, SFViewObject, Storage, Stream, StorageEnum, LinkTargetItem;
  GetDisplayName including SIGDN_FILESYSPATH, which needs SFGAO_FILESYSTEM, and SIGDN_URL
  through `UrlCreateFromPathW`; GetAttributes; Compare by COM identity), `IPersistIDList`,
  `IParentAndItem` and `IEnumShellItems`, with XP's IIDs; and the file extract-icon object
  (`exshell_extracticon.c`: `IExtractIconW/A`, the system image list for the "*" location,
  `SHDefExtractIconW` otherwise). The augmented shell32 forwards `SHCreateShellItem` by name
  (W2K's ordinal 282 is OpenAs_RunDLLW) and `SHCreateFileExtractIconW` pinned to ordinal
  743, free in the Windows 2000 shell32.
- **PowerPoint: 0xC06D007E, then MSO's hang detector.** GFX.DLL (OfficeArt) calls the
  delay-loaded `d3d9!Direct3DCreate9` without a delay-load exception handler: on XP SP2+
  d3d9.dll is part of Windows. On Windows 2000 it comes with **DirectX 9.0c** (the
  February 2010 redistributable is the last that installs there); without it the
  delay-load raises 0xC06D007E and MSO's crash/hang mechanism (0x39CB4373: SuspendThread /
  SetThreadContext EIP = 0x39CB426B -> RaiseException 0xE0000002) takes the main thread
  down. DirectX 9.0c is a Microsoft redistributable installed by the user, so it is a
  documented prerequisite (OFFICE_INSTALL.md), not something ExWrapper reimplements.
  **Superseded 2026-12-14:** ExWrapper now installs Windows XP SP3's own DirectX 9.0c core
  runtime from the user's XP SP3 media and gives it the kernel entry points it needs on Windows
  2000's own kernel; PowerPoint starts (see "Direct3D 9 on Windows 2000" below).
- Outlook's Social Connector imports urlmon `CoInternetSetFeatureEnabled` (Internet
  Explorer's feature control, which came with Windows XP SP2: neither Windows 2000's IE 5.01
  nor IE 6 SP1 has it), and InfoPath delay-imports it with `CreateURLMonikerEx`: ExUrlmon
  implements the feature control (see "Internet Explorer's feature control" below), and
  Internet Explorer 6 SP1 -- ExWrapper's prerequisite now -- has `CreateURLMonikerEx`.
- **Still open** (traced, not yet fixed): (OneNote's crash report on closing is fixed: see
  "OneNote's crash report on closing" below; the blank "initial sections" location of the early
  runs is no longer seen, and Word's "Product Activation Failed" is fixed: see "Office 2010
  applications: the license cannot be verified" below); InfoPath asks
  for Internet Explorer 6 (a user prerequisite: IE 6 SP1 is the last for Windows 2000);
  delay-loaded XP additions in cryptui are reached only on particular paths (iphlpapi's
  `GetBestInterfaceEx` is now ExWsock's and credui.dll comes from the XP payload, see "Outlook's
  and SharePoint Workspace's password prompt"; crypt32's Base64 conversions are now ExCrypt's; dbghelp's minidump functions
  are ExDbghelp's, see "Windows XP's minidump writer"; wininet's `InternetGetCookieExW` comes with
  Internet Explorer 6 SP1's wininet.dll, see "What Internet Explorer 6 SP1 changes").

### Office 2010 applications: the license cannot be verified (2026-12-08)

**Symptom.** With the license in its valid grace period on the service side (`OSPP.VBS /dstatus`:
"---OOB_GRACE---", 0x4004F00C; event 1003 for the KMS-client SKU: grace type 5, 30 days), every
Office application painted "**non-commercial use (Product Activation Failed)**" in its caption
(drawn by MSO, so `GetWindowText` never showed it), raised "*Microsoft Office Professional Plus
2010 cannot verify the license for this product. You should repair the Office program by using
Control Panel*" a few seconds after start and **closed itself** once it was dismissed
(`TerminateProcess(self, 1)`). OFFSMOKE had only seen it as an unexplained `#32770` window titled
with the application's name (its message is drawn by MSO's own control, `MSOUNISTAT`, which the
tool now reports).

**Trace (gdb on Windows 2000, `harness/capture_licensetrace.py`).** Every `SL*` call into the
licensing client osppc.dll succeeded (`SLOpen`, `SLConsumeRight`, the policy comparisons,
`SLGetLicensingStatusInformation`: the SKU in grace). The alert's frame chain led to MSO.DLL
14.0.4760's decision `0x39042b5c` (`[this+0xe8] < 0` -> "cannot verify", `0x39a8362c`), and a
write watchpoint on `[this+0xe8]` to the result of a Warbird-protected evaluation (`0x398d8a6c`
runs an encrypted fragment described by the 32 bytes after the call). Decompiling MSO with Ghidra
and tracing ExAdvapi's CryptoAPI entry points showed what that evaluation needs:

1. **Session key** (`0x3908856b`, right after `SLOpen`): `CryptAcquireContextA(NULL, NULL,
   PROV_RSA_AES, CRYPT_VERIFYCONTEXT)`; `CryptGenKey(CALG_AES_256, CRYPT_EXPORTABLE)`; the
   service's 1024-bit RSA `PUBLICKEYBLOB` embedded in MSO (`0x3a043828`) imported;
   `CryptExportKey(SIMPLEBLOB, PKCS#1 v1.5)` -> `SLSetAuthenticationData`. Windows 2000 has no
   type-24 provider: the acquisition failed with `NTE_PROV_TYPE_NOT_DEF` (0x80090017), which MSO
   kept as its validation result.
2. **Answer authentication** (`0x39089539`): MSO serializes the licensing answer, computes
   **HMAC-SHA1** keyed with that session key (`CryptCreateHash(CALG_HMAC, key)`, `HP_HMAC_INFO`
   with the default pads), and compares it with the MAC the service returns through
   `SLGetAuthenticationResult` (header `{size, 2, 20}`; mismatch -> 0xC004F027
   `SL_E_TAMPER_DETECTED`). With step 1 fixed this failed with `NTE_BAD_ALGID` (the provider had
   no keyed hashes), and MSO reported 0xC004E003.

**Fix -- from foundations, nothing patched.** The PROV_RSA_AES provider (B13) became
**system-wide** -- advapi32's CryptoAPI exports forwarded to ExAdvapi's dispatcher, the genuine
routines kept at ordinal-only aliases -- because MSO.DLL is a DLL inside every application (an
image-scoped redirection cannot reach it) and its handles flow on into crypt32; and the provider
gained **`CALG_HMAC`** (plus `CryptDeriveKey`, `CryptHashSessionKey`, `CryptSetProvParam`). The
service side, which serves the same authenticated session, uses the same provider.

**Validated on Windows 2000** (upgrade run #10, 2026-12-08): the alert is gone -- OFFSMOKE lists no
license dialog for Word, Excel or Picture Manager any more (Word reaches its first-run "Welcome to
Microsoft Office 2010" dialog, which only follows a passed license check); `aesprovtest.exe`
20/20 including the system-wide checks; `OSPP.VBS /dstatus` unchanged (OOB grace, 30 days).
The trace of MSO's calls is reproducible with `harness/capture_licensetrace.py`
(`TRACE_WATCH=0x13702e8` for the result cell; MSO's licensing object sits at `0x1370200` in
WINWORD.EXE on these images).

### Office 2010: SharePoint Workspace exits with -5 — Windows XP's CopyFileEx flags (2026-12-08)

**Symptom.** SharePoint Workspace (GROOVE.EXE) ended about five seconds after it started, with
exit status `0xFFFFFFFB` (-5), showing nothing. Its license check passes (MSO's decision cell
`[this+0xe8]` = 0, same trace as above).

**Trace (gdb on Windows 2000, `harness/capture_licensetrace.py` with `TRACE_TARGET=GROOVE.EXE`).**
After MSO.DLL loads the Office document cache CSI.DLL (`MsiProvideQualifiedComponentEx`,
qualifier `Csi.dll.x86`), CSI.DLL threw C++ exceptions (`MsoCF::CErrorException` /
`Ofc::CException`; the tracer now decodes the thrown type from the `_ThrowInfo`), rethrew them up
to MSO and GROOVE.EXE, and GROOVE.EXE ended itself with `TerminateProcess(GetCurrentProcess(),
-5)` from `GROOVE.EXE+0x5aaaf2`. Entry probes (`TRACE_PROBES`) on CSI.DLL's two error throwers
(`0x3c398d5d`, `0x3c3ff1b8`) gave the error: **87, ERROR_INVALID_PARAMETER**, for a file named
`{GUID}`. Ghidra on CSI.DLL: the caller (`0x3c29503c`) fills the cache by copying a file to a new
GUID-named file and retries with another GUID while the answer is ERROR_FILE_EXISTS; the copy
(`0x3c2957b9`) is `CopyFileExW(source, destination, progress, data, NULL, flags)` with flags
**`COPY_FILE_ALLOW_DECRYPTED_DESTINATION` (0x8)**, `| COPY_FILE_FAIL_IF_EXISTS` (0x9) in that
path.

**Root cause, from the two kernels (Ghidra).** Windows 2000's `BasepCopyFileExW` (kernel32
5.0.2195, the worker behind every CopyFile* entry point) refuses `copyFlags & 0xFFFFFFF8` and
`privateFlags & 0xFFFFFC07`: bit 0x8 is one of its PRIVATE flags (PrivCopyFileExW: open the
destination with WRITE_DAC and copy the DACL). Windows XP SP3 (5.1.2600.5512) moved every
private flag up one bit (masks `0xFFFFFFF0` / `0xFFFFF80F`) and made 0x8 the public
`COPY_FILE_ALLOW_DECRYPTED_DESTINATION`. XP uses it in one place, the check its copy engine
runs once the destination exists (`0x7c8285ae`): an encrypted source whose destination came out
unencrypted (a file system that cannot encrypt) makes XP delete the destination and fail with
ERROR_ENCRYPTION_FAILED -- unless the caller passed the flag, or the destination is on a remote
device and the policy `HKLM\Software\Policies\Microsoft\Windows\System`
`CopyFileAllowDecryptedRemoteDestination` = 1 allows it, or a PrivCopyFileExW caller's
callback accepts the loss. A destination that cannot be created fails on both systems alike.
Windows 2000's engine has no such check (no ERROR_ENCRYPTION_FAILED in its copy code): it
always keeps a decrypted destination -- exactly what the flag asks for.

**Fix -- from foundations, nothing patched.** `modules/exkernel/exkernel_filecopy.c`:
`CopyFileExW` / `CopyFileExA` validate the flags against XP's public set (any other bit --
0x10, Vista's `COPY_FILE_COPY_SYMLINK` -- fails with ERROR_INVALID_PARAMETER, as on XP), remove
`COPY_FILE_ALLOW_DECRYPTED_DESTINATION` (its meaning is the Windows 2000 engine's own behaviour,
and its bit means something else to that engine), and run the genuine Windows 2000 routine with
the remaining flags, progress routine and cancel flag. The augmented kernel32 forwards both
exports to ExKernel (`tools/augment_sysrepl_office.py`, `KERNEL32_REDIRECTS`), so every program
gets XP's flag set; the genuine routines stay at **ordinal-only aliases 1100 (CopyFileExW) and
1101 (CopyFileExA)** -- the same mechanism as the CryptoAPI redirect, with the same detection of
a forwarding kernel32 without aliases. kernel32's own CopyFileW/CopyFileA/CopyFileExA/MoveFile*
call the genuine code directly. The ANSI form converts nothing itself: the genuine
`CopyFileExA` converts with the code page the process's file APIs use (ANSI or OEM), on every
language edition.

**Kept as on Windows 2000, deliberately:** a copy WITHOUT the flag still produces a decrypted
destination instead of XP's ERROR_ENCRYPTION_FAILED. On XP that refusal is half of a pair whose
other half is the shell's "Confirm Encryption Loss" dialog (which retries with the flag); no
Windows 2000 program has that dialog or knows the error, so the refusal would only make
encrypted files impossible to copy to a diskette or a share from Explorer. `PrivCopyFileExW`
(undocumented, backup tools) keeps Windows 2000's private-flag layout.

**Test.** `test/filecopytest.c` (FILECOPY.EXE, run by `GOFFAES3.BAT` after the provider
self-test): the routing (kernel32's exports are ExKernel's; the genuine routines at 1100/1101
still refuse the XP flag on their own), and XP's contract through kernel32 by name -- the copy
with the flag, FAIL_IF_EXISTS -> ERROR_FILE_EXISTS (CSI.DLL's retry condition), overwrite,
RESTARTABLE, refusal of 0x10 and 0x800, the progress routine with the caller's data and its
cancel (ERROR_REQUEST_ABORTED, no destination left), a cancel flag set beforehand, and the
ANSI form -- all in the user's temporary folder.

**Validated on Windows 2000** (upgrade run #11, 2026-12-08, through the installer): FILECOPY
15/15, AESPROV 20/20; SharePoint Workspace no longer ends with -5 -- it now gets past the
document cache and stops later with Office's "has encountered a problem and needs to close"
report (exit status 2), traced next.

### Office 2010: SharePoint Workspace exits with code 2 — Windows XP's 64-bit integer OLE Automation (VT_I8 / VT_UI8) (2026-12-08)

**Symptom.** With its CopyFileEx exit (-5, above) fixed, SharePoint Workspace (GROOVE.EXE) got
further and then ended with Office's "has encountered a problem and needs to close" report and
exit status 2.

**Trace (gdb on Windows 2000, `harness/capture_licensetrace.py` with entry probes).** GROOVE's
fatal-error routine (`0x2ed51b00`: error object, show-message, crash and exit-code arguments)
was reached from its HRESULT-to-fatal-error helper (`0x2ed54c6c`) with **0x80020008,
DISP_E_BADVARTYPE**, returned by GROOVE's own `VariantClear` wrapper (`0x2e0162bb`; its failure
path `0x2e5a66f4`, assertion tag `0x61337170`) for a **VT_UI8** VARIANT. GROOVE then raises
0xE0000002 (the Watson report) and calls `TerminateProcess(..., 2)`.

**Root cause, from the two oleaut32s (Ghidra).** Every Variant routine of Windows 2000's
oleaut32 (2.40.4522) checks the VARIANT type against a list without VT_I8 (20) and VT_UI8 (21)
(`0x779ddb30`); Windows XP SP3's (5.1.2600.5512, `0x7712499a`) has both. So on Windows 2000
`VariantClear`, `VariantCopy` and `VariantCopyInd` refuse a 64-bit integer VARIANT (a value,
a reference to one, or an array of them -- which is then never freed), `VariantChangeType(Ex)`
has no conversion to or from them (its conversion table, indexed by source * 24 + target, has
no such entries), `SafeArrayCreate*` refuse them as element types, every routine that clears or
copies the elements of an array of VARIANTs fails on (or leaks) them, and the 55 conversion
entry points XP added (VarI8FromStr, VarUI8FromR8, VarBstrFromI8, VarCyMulI8, ...) do not
exist.

**Fix -- Windows XP's support, implemented in ExOleaut, nothing patched.**
`modules/exoleaut/` (reverse-engineered from XP SP3's oleaut32; XP's addresses are in the
sources):
* `exoleaut_int64.c` -- the 55 conversion routines, with XP's ranges (VarI8FromR8 only
  -2^62 <= x < 2^62; VarUI8FromR8 -0.5 <= x < 2^64; VarCyFromI8 strictly inside
  +-922337203685477), its round-half-to-even done the way XP does it through the x87 unit (the
  instruction sequences are XP's: FILD/FISTP under the thread's precision control, the
  truncating control word of `_ftol`, the low-63-bits-plus-top-bit sum for unsigned values),
  XP's own DECIMAL-to-double arithmetic, its digit arithmetic over `VarParseNumFromStr`
  (VarI8FromStr: at most 19 integer digits, &H/&O up to 65 bits; VarUI8FromStr: XP's
  `VarNumFromParseNum` for VT_UI8, 20-digit and 10-digit rules included) and
  `LOCALE_USE_NLS` formatting from the locale's own number conventions (`GetNumberFormatW`).
  The routines XP exports twice keep one implementation (VarBoolFromI8/UI8, VarUI1FromI8/UI8,
  VarUI2FromI8/UI8); VarUI8FromBool sign-extends like XP's.
* `exoleaut_variant.c` -- `VariantClear`, `VariantCopy`, `VariantCopyInd`,
  `VariantChangeType(Ex)`: XP's type check; XP's conversion table rows and columns for VT_I8 /
  VT_UI8 (INT -> I8 has no entry but UINT -> I8 has, I8 <-> UI8 copies the 64 bits, a DATE is
  range-checked after the double conversion, ...); XP's loop that follows VT_BYREF (to a
  scalar, a DECIMAL, an array or a VARIANT) and fetches an object's value property
  (`DISPID_VALUE`, property get) before converting; XP's store, which releases the
  destination's old value only after a successful conversion, so converting in place works.
* `exoleaut_safearray.c` -- arrays of VT_I8 / VT_UI8 / VT_INT_PTR / VT_UINT_PTR created as XP
  creates them (a descriptor recording the element type, from Windows 2000's own
  `SafeArrayAllocDescriptorEx` / `SafeArrayAllocData`; a vector built by Windows 2000 for a
  same-size type and given the element type XP records); arrays of VARIANTs holding 64-bit
  values destroyed, copied, read, written and shrunk with XP's element handling; and **every
  vector** from `SafeArrayCreateVector` recording its element type (`FADF_HAVEVARTYPE`), as
  XP's (`0x771251e9`) does for every type -- Windows 2000's recorded none, so
  `SafeArrayGetVartype` failed on its vectors (E_INVALIDARG) and `SafeArrayCopy` made copies
  that recorded none either. (Windows 2000's `SafeArrayCreateVectorEx` already records the
  type as XP's does; its vector block has the same 16-byte header in front of the descriptor
  that holds the recorded type.)
* `exoleaut_dispcall.c` -- `DispCallFunc` with VT_I8 / VT_UI8 arguments and results. Windows
  2000's (`0x779d7c00`) and XP's (`0x77135c16`) are the same routine except for those two types:
  XP pushes their eight bytes and stores a 64-bit result from EDX:EAX; Windows 2000 refuses
  such an argument (E_INVALIDARG) and, for such a result, makes the call and then returns
  E_INVALIDARG with the result thrown away. A call with neither goes to the genuine routine; a
  call with one is made XP's way (its checks in its order, its stack layout -- the object, the
  hidden result pointer of a VARIANT/DECIMAL result or of a method's CY, then the arguments --
  its result stores and error codes) through a small piece of machine code that copies the
  argument image onto the stack, calls, and reports EDX:EAX, st(0) and the stack balance. XP
  also marks the thread around the call (TEB `SafeThunkCall`, +0xFB4) for XP SP2's ATL-thunk
  emulation under DEP; Windows 2000 has neither, so the mark is left out. oleaut32's own
  callers of DispCallFunc (`ITypeInfo::Invoke`, the standard dispatch) call Windows 2000's
  routine directly and are unaffected.

**How programs reach it, and why existing programs see no change.** The augmented oleaut32
(`tools/augment_sysrepl_office.py`) forwards XP's new entry points by name and at **XP's own
ordinals** (327, 329, 333-349, 360-379, 425-441 -- all empty on Windows 2000), and REDIRECTS
`VariantClear`, `VariantCopy`, `VariantCopyInd`, `VariantChangeType`, `VariantChangeTypeEx`,
the eleven SafeArray routines above, the six BSTR routines (see SetOaNoCache below) and
`DispCallFunc` to ExOleaut, keeping each original at an **ordinal-only alias 1100..1122** -- the CryptoAPI /
CopyFileEx mechanism. Each redirected routine first decides whether the request involves a
64-bit integer anywhere: in the value, behind a reference, inside an array of VARIANTs, in the
destination it is about to overwrite, or (for a conversion) in an object's value property. If
not, the genuine Windows 2000 routine runs unchanged (the one addition: a vector made by
`SafeArrayCreateVector` records its element type, as above); if so, XP's algorithm runs, with
the genuine routines doing every part that has no 64-bit value in it (a BSTR, an object, the
array memory). The genuine routines are resolved once, at process attach (from inside the
loader lock the attaching thread already holds), never on a thread's first call.

**Kept as on XP, deliberately:** the +-2^62 range of the signed conversions from a double; no
conversion from VT_INT; VT_I8 <-> VT_UI8 copying the bits without a range check; VARIANT_TRUE
becoming 0xFFFFFFFFFFFFFFFF as an unsigned value; no rounding of a 10-digit string that starts
with 4 in VarUI8FromStr; the four-character limits of XP's locale record (a grouping longer
than "3;0" counts as 3).

**Corrected, deliberately (XP defects that produce wrong numbers, not errors):**
1. XP's VarBstrFromI8 formats a negative number from its low 32 bits only (-4294967297 ->
   "-1"); here every value is formatted in full.
2. XP's VarUI8FromR8 (and so R4, DATE, and scaled DECIMALs) converts the integer part with a
   signed truncation: every value from 2^63 to 2^64 becomes 9223372036854775808. Here they
   convert exactly.
3. XP's VarUI8FromDec returns the magnitude of a negative integer DECIMAL whose upper or lower
   half is zero (-5 -> 5); here any negative non-zero value is DISP_E_OVERFLOW, as XP does for
   every other negative value.
4. XP's VarI8FromCy (`0x7716e1a6`) decides its rounding from a remainder whose upper half it
   computes from zero instead of from the amount's upper 32 bits (`xor ecx,ecx` / `sub` /
   `sbb ecx`), so the remainder is right only for 0 .. 429 496.7295: every negative amount and
   every larger one ends one step further from zero than its truncation (-1 -> -2,
   -0.4 -> -1, -2.5 -> -3, 500 000 -> 500 001). Here the remainder is exact and XP's own rule
   (round half to even) applies, so VarI8FromCy agrees with VarI4FromCy -- Windows 2000's and
   XP's -- wherever both are defined (the test checks Windows 2000's VarI4FromCy as the
   reference).
5. `LOCALE_USE_NLS` for en-US with `LOCALE_NOUSEROVERRIDE`: XP's oleaut32 copies that one
   locale record from a built-in table (`0x7713ce08`) instead of reading the locale -- Windows
   2000's table, byte for byte (`0x779bc638`), laid out for Windows 2000's record, which has no
   negative-number-order field. XP's record gained one at +0x44, in front of the digit count,
   so XP takes en-US's digit count (2) as the order: "- 1,234" instead of en-US's "-1,234".
   Here the record is read from the locale, as XP reads it for every other locale and flag
   combination.

**SetOaNoCache (ordinal 327).** XP's switch that turns oleaut32's per-thread cache of freed
BSTR blocks off for the process (Firefox-family browsers call it at start-up; see the Mypal
correction). It sets a flag; while it is clear, the redirected `SysAllocString`,
`SysAllocStringLen`, `SysAllocStringByteLen`, `SysReAllocString`, `SysReAllocStringLen` and
`SysFreeString` run Windows 2000's own routines untouched; once it is set they allocate from
and free to the COM task allocator directly, sized and laid out as XP lays out a BSTR. Windows
2000's cache takes its blocks from the same allocator, so a string may be freed on either side.
Strings oleaut32 allocates internally still pass through its cache (Windows 2000 cannot switch
it off) -- which changes only when memory is returned.

**Test -- XP's own DLL, in the same process.** XP SP3's oleaut32.dll loads on Windows 2000 +
ExWrapper under another name (every function it imports exists), so `test/oleauti8test.c`
(OLEI8.EXE, run by `GOFFAES3.BAT`) loads it as XPOLEAUT.DLL from its own folder (test lab only:
`harness/build-exwdata.sh` stages it from `$EXW_XP_OLEAUT32`; never committed or shipped) and
runs every case through it and through the system's oleaut32, comparing the results line by
line in `OLEI8RPT.TXT`: (A) routing -- XP's ordinals and names lead to one routine, the
redirects to ExOleaut, the aliases to the genuine code; (B) every conversion routine with
boundary, rounding, overflow, NaN/infinity, invalid and locale-dependent inputs (three locales,
with and without user overrides; five for LOCALE_USE_NLS); (C) VariantChangeTypeEx -- every
source type to VT_I8/VT_UI8, VT_I8/VT_UI8 to every target type (including the illegal and the
array/reference ones), references, objects (value property returning a 64-bit value, a string,
another object, failing), in-place conversion and destinations that hold 64-bit values,
VariantChangeType; (D) VariantClear/Copy/CopyInd over eleven shapes and four destinations;
(E) SafeArrays of the four new element types through all four creators, arrays of
VARIANTs holding 64-bit values (copy-data over one, put over a 64-bit element, a locked array,
redim, clear), and the vectors of every element type, valid or not, through both vector
creators and `SafeArrayCopy` (features and recorded type); (F) the five corrected defects
against their correct values, with Windows 2000's own VarI4FromCy as the reference for the
fourth; (H) DispCallFunc: functions and methods with 64-bit arguments and results, both
calling conventions, every result kind (EDX:EAX, st(0), the hidden VARIANT/CY pointer), the
refusals, and calls without a 64-bit value; (G)
SetOaNoCache by ordinal and the BSTR routines after it. Reference counts of the test objects
are part of every object result, so a missing or extra Release shows as a difference.

**Validation (Windows 2000 SP4 + Rollup 1 VM, 2026-12-08).** OLEI8.EXE against XP SP3's own
oleaut32 in one process: `OLEAUTI8: RESULT cases=6350 same=6350 diff=0 checks=45
checkfail=0` -- every case identical, the 45 checks of section F at their correct values (XP's
defect values beside them, and Windows 2000's own VarI4FromCy agreeing with the corrected
VarI8FromCy), all 22 redirects in ExOleaut with the genuine routines at their aliases. The
earlier runs of the same test are what found defects 4 and 5 and the vectors' missing element
type (38 differences: VarI8FromCy, en-US `LOCALE_USE_NLS` without user overrides,
`SafeArrayCreateVector`), each traced to XP's instructions before it was settled.

Upgrade acceptance run #13 (2026-12-08, `harness/run-acceptance.sh --upgrade`: the installer
deploys the augmented oleaut32 and ExOleaut, phase B checks the installed files): OLEI8.EXE
against the installed set gives the same `cases=6350 same=6350 diff=0 checks=45 checkfail=0`,
AESPROV 20/20, FILECOPY 15/15, and **SharePoint Workspace starts** -- "Opening - Microsoft
SharePoint Workspace", its notification-area icon, no crash report -- so OFFSMOKE counts 9 of
10 applications started (PowerPoint: the DirectX 9.0c prerequisite). Run #12, with the 64-bit
types but neither the recorded vector type nor the routines resolved at process attach, still
ended GROOVE.EXE with Office's crash report (exit 2) after 51 s; GROOVE.EXE imports both
`SafeArrayCreateVector` and `SafeArrayGetVartype`.

Upgrade acceptance run #14 (2026-12-08, with `DispCallFunc`): OLEI8.EXE against the installed
set gives `cases=6384 same=6384 diff=0 checks=45 checkfail=0` -- section H's calls through
`DispCallFunc` (64-bit arguments and results of every kind, both calling conventions, the
refusals, calls without a 64-bit value) identical to XP's, and the 23 redirects in ExOleaut with
the genuine routines at their aliases 1100..1122 -- with AESPROV 20/20 and FILECOPY 15/15 as
before.

### Office 2010: SharePoint Workspace cannot create its account — "Property name is invalid." (MSXML 3.0) (2026-12-08)

**Symptom.** With Windows XP's 64-bit integer OLE Automation in place, SharePoint Workspace
(GROOVE.EXE) starts and shows its first-run *Account Configuration Wizard*. Creating the
account ("Create the account using your e-mail address", any name and address, Finish) ends in
"SharePoint Workspace Error -- Property name is invalid. HRESULT: 0x80004005".

**Trace (gdb on Windows 2000, `harness/capture_licensetrace.py`).** The text is MSXML's message
0xC00CE21D (`setProperty` / `getProperty` with a name the parser does not know). It is raised in
**msxml3.dll** -- `msxml3.dll+0x46066 ... +0x614ce`, called from GROOVE.EXE `0x2e346226`
(its `IXMLDOMDocument2::setProperty` helper) for the call at `0x2e3462e2`. That is GROOVE's
XML document factory (`0x2e346248`, 60 callers): it creates every XML document as an MSXML 3.0
`DOMDocument30` / `FreeThreadedDOMDocument30` and sets `ProhibitDTD` and **`MaxElementDepth`
(256)** on it. MSXML 6 (whose own property table was checked too) is not involved.

**Root cause: Windows 2000's MSXML 3.0 is older than Windows XP's.** Windows 2000 SP4 carries
MSXML 3.0 SP5 (`msxml3.dll` 8.50.2162.0), whose `setProperty` knows `ProhibitDTD` but not
`MaxElementDepth`; Windows XP SP3 carries MSXML 3.0 post-SP9 (8.90.1101.0), which knows both.
Microsoft updated MSXML 3.0 on Windows 2000 SP4 too -- MS07-042 and MS08-069 (KB955069) list
"Microsoft XML Core Services 3.0" on "Microsoft Windows 2000 Service Pack 4" -- so a Windows 2000
that has Microsoft's MSXML 3.0 updates has what SharePoint Workspace needs.

**Resolution: a Microsoft prerequisite, like MSXML 6.0.** Nothing in Windows 2000 is missing that
ExWrapper should provide; Microsoft's own component is out of date. Install Microsoft's MSXML 3.0
security update for Windows 2000 SP4 (KB955069, MS08-069, or the earlier MS07-042 update) -- see
`OFFICE_INSTALL.md`. XP SP3's `msxml3.dll` 8.90.1101.0 (CD: `I386\MSXML3.DL_`) imports nothing
that Windows 2000 + ExWrapper lacks; it loads its resource DLL `msxml3r.dll` from its own folder
(`GetModuleFileNameW` of itself, the file name replaced, `LoadLibraryExW(...,
LOAD_LIBRARY_AS_DATAFILE | LOAD_WITH_ALTERED_SEARCH_PATH)`) and does not load without it -- the
test lab's stand-in therefore carries both files (acceptance run #14, with `msxml3.dll` alone on
the data disk: `regsvr32` ended with 3, "LoadLibrary failed").

**Checked on Windows 2000 (2026-12-08).** With XP SP3's `msxml3.dll` registered from the data
disk (the test lab's stand-in for the update; `regsvr32` succeeds), the wizard gets past
"Property name is invalid." and account creation stops at a later step: "Account Creation
Failure -- An account could not be created." -- the next section.

### Office 2010: SharePoint Workspace cannot create its account — "An account could not be created." (CryptProtectData; ExCrypt) (2026-12-08)

**Symptom.** With MSXML 3.0 SP9 or later in place, SharePoint Workspace's first-run wizard
("Create the account using your e-mail address", any name and address, Finish) ends in
"Account Creation Failure -- An account could not be created." (string 7543 of
GrooveIntlResource.dll).

**Trace (gdb on Windows 2000, `harness/capture_licensetrace.py`, probes on the wizard).** The
message is shown by a `catch (...)` handler (GROOVE.EXE `0x2e611477`) of the wizard's
account-creation routine (`0x2e4da51x`, try states 6..7). The exception it catches is a
`GCError` carrying **E_INVALIDARG**, thrown at `0x2e5a513d` (an Office assert tag, 'hms.') when
GROOVE's DPAPI wrapper (`0x2e1a3b11`) gets FALSE from
`CryptProtectData(&secret, NULL, NULL, NULL, NULL, CRYPTPROTECT_UI_FORBIDDEN, &blob)` --
crypt32 reached through GROOVE's delay-load table (slot `0x2f81d044`). The secret is a UTF-16
string of the new account; **the description is NULL**.

**Root cause: Windows 2000's CryptProtectData requires a description.** Windows 2000 SP4 Rollup
1's crypt32 (5.131.2195.6926, `CryptProtectData` at `0x7c744955`) refuses `pDataOut`, `pDataIn`,
`pDataIn->pbData` -- and `szDataDescr` -- when NULL, with ERROR_INVALID_PARAMETER (Microsoft's
documentation says the same: "Windows 2000: This parameter is required and cannot be set to
NULL"). Windows XP SP3's (5.131.2600.5512, `0x77a8b942`) first replaces a NULL description with
an empty string (`0x77a8b975`: the string at `0x77a842b8`) and then checks the other three the
same way, with the same error, before it calls the DPAPI server in the LSA as Windows 2000 does.

**Resolution: Windows XP's CryptProtectData, system-wide -- a new module, ExCrypt.** The
augmented crypt32 (`tools/augment_sysrepl_office.py`, `CRYPT32_REDIRECTS`; `build/augment_crypt32.sh`;
crypt32 joins the system DLL set, the WFP catalog now has 23 members) redirects
`CryptProtectData` to `ExCrypt.dll` (`modules/excrypt/excrypt_dpapi.c`), the genuine routine kept
at the ordinal-only alias 1100. ExCrypt does what XP does: a NULL description becomes `L""`;
the checks, the server call, the blob and the errors are the genuine routine's, so the blob
carries the same empty description XP's would. ExCrypt resolves the genuine routine once, at
process attach (as ExOleaut does), never loading anything under the loader lock.

**XP's crypt32 conversions too.** crypt32 is also where Windows XP added the binary ⇄ text
conversions `CryptBinaryToStringA/W` and `CryptStringToBinaryA/W`, and Office 2010's MSO.DLL --
loaded by every Office application -- imports `CryptBinaryToStringW` and `CryptStringToBinaryW`
through its delay-load table (on Windows 2000 the first call would fail in the delay-load
helper). ExCrypt implements the four (`excrypt_strings.c`), forwarded from the augmented crypt32
by name and at XP's own ordinals 1131/1132/1218/1219, reverse-engineered from XP's crypt32
(`0x77ab4020`, `0x77ab433f`, `0x77ab452b`, `0x77ab461d` and their helpers): Base64 at 64
characters a line, each line -- the last too -- ended by CRLF (LF with CRYPT_STRING_NOCR), with
the CERTIFICATE / NEW CERTIFICATE REQUEST / X509 CRL markers for the three header formats; hex
dumps of 16 bytes a line (TAB, two spaces before the ninth byte, `%04x` addresses, the ASCII
column after `(17 - n) * 3 (+1)` spaces); decoding of any `-----BEGIN ...-----` block (up to two
extra dashes, the skip count), Base64 with white space and `=` padding, hex with `, -` and
white-space separators, the three hex-dump layouts (addresses rising by 16, only the last line
short), and the "any" formats in XP's order (HEX_ANY: HEXADDR, HEXASCIIADDR, HEX, HEXASCII;
BASE64_ANY: BASE64HEADER, BASE64; ANY: those and BINARY). XP's quirks are kept -- an empty input
is refused, a format number XP does not know encodes as plain Base64, a length of 0 counts the
text's NUL (so a hex text given that way fails, as on XP), the Unicode forms convert through the
ANSI code page and skip a byte order mark, CRYPT_STRING_BINARY with the Unicode forms copies the
bytes themselves, every SetLastError XP makes on the way (even on success) -- and **two XP
defects are corrected**: (1) an encoder whose buffer holds the text but not its NUL returns
success, as XP does, but XP writes the NUL one character past the buffer (`0x77ab41f2`), which
ExCrypt does not; (2) CRYPT_STRING_BINARY decoding (also CRYPT_STRING_ANY's last resort) into a
buffer copies and reports as many bytes as the buffer holds (`0x77ab44c5` compares and copies
`*pcbBinary`, not `cchString`), reading past a shorter input; ExCrypt copies as many bytes of the
input as the buffer holds -- XP's result whenever the input is at least as long as the buffer.

**Held to XP.** `test/host/excrypt_strings_hosttest.py` runs Windows XP SP3's own crypt32 and the
shipped `ExCrypt.dll` side by side in one Unicorn emulator (`test/host/pe_emulator.py`: both
images mapped at their bases, their imports served by Python for the "C" locale and code page
1252, FS a real TEB): every format 0..13 with and without CRYPT_STRING_NOCR, data of 0..300 bytes,
size queries, exact, short and roomy buffers, A and W; then the encoders' output and thousands of
mutations of it through the decoders (white space, separators, dropped / replaced / doubled
characters, padding, damaged PEM markers, bytes 0x80..0xFF, NULs, byte order marks), comparing
the return value, the last error, the length, the buffer and the 16 bytes after it, the skip
count and the format found: **51886 cases, 50347 identical, 924 the corrected defect 1, 615 the
corrected defect 2, 0 different.** On Windows 2000, `test/crypt32test.c` (CRYPT32T.EXE, run by
GOFFAES3.BAT) checks the routing and XP's contracts through crypt32 by name.

**Checked on Windows 2000 (2026-12-08).** Upgrade acceptance run #15 (CryptProtectData only):
`CRYPT32: RESULT pass=13 fail=0` -- crypt32's CryptProtectData is ExCrypt's, the genuine routine at
1100 still refuses a NULL description, and through crypt32 data protected with no description
comes back with an empty description, a description travels with the data, entropy must match,
CRYPTPROTECT_LOCAL_MACHINE works, the three missing-pointer cases are refused with
ERROR_INVALID_PARAMETER; OLEI8 6384/6384, AESPROV 20/20, FILECOPY 15/15, the MSXML 3.0 stand-in
registered (`rc=0`), 9 of 10 applications start. Then SharePoint Workspace's wizard on that
system: **the account is created** and SharePoint Workspace opens its **Launchbar** (Workspaces
and Contacts, "This list shows your workspaces. To create a workspace, click New."), with the
notifications "Please enable account recovery for your account to avoid data loss", "Your
contact information is listed in the local network directory!" and, offline, "Cannot contact
provisioning server." -- what it shows on any computer without a network. Upgrade acceptance run
#16 (with the string conversions): `CRYPT32: RESULT pass=26 fail=0` -- the thirteen checks above
and thirteen more: crypt32's four conversion names are ExCrypt's, and through crypt32 they give
XP's own results (the size query counting the NUL, Base64 with CRLF and with LF, a CERTIFICATE
PEM block, a HEXASCIIADDR dump of 20 bytes, the Unicode encoder, the empty-input and short-buffer
refusals, a PEM block after other text found by CRYPT_STRING_ANY with skip 6, the dump decoded
by CRYPT_STRING_HEX_ANY as HEXASCIIADDR, a Unicode Base64 text after a byte order mark, and a hex
text given with length 0 refused as XP refuses it); OLEI8 6384/6384, AESPROV 20/20, FILECOPY
15/15, 9 of 10 applications start.

### Office 2010: Office's ink components cannot load — Windows XP's msvcp60.dll (2026-12-08)

**Found while tracing OneNote.** The API trace on the guest (`harness/capture_licensetrace.py`
through the QEMU gdb stub, ONENOTE.EXE as its target) shows OneNote calling
`LoadLibraryExW("<Common Files>\Microsoft Shared\INK\INKOBJ.DLL", NULL,
LOAD_WITH_ALTERED_SEARCH_PATH)` four times within three seconds at every start, each returning
NULL with error 126 (ERROR_MOD_NOT_FOUND). Loading INKOBJ.DLL on its own (`OFFSMOKE.EXE
/load`) names the missing piece: "The dynamic link library MSVCP60.dll could not be found".
Office's ink components -- the Tablet PC ink objects INKOBJ.DLL and INKDIV.DLL in `Common
Files\Microsoft Shared\INK`, and the pen input service `wisptis.exe` -- import **msvcp60.dll,
the Visual C++ 6.0 C++ runtime** (the Standard C++ Library). Every Windows XP has it in system32
(XP SP3: 6.02.3104.0); Windows 2000 does not ship it (the clean SP4 + Rollup 1 system32 has only
msvcp50.dll).

**Why a payload and not a module.** msvcp60.dll is not a Windows API that ExWrapper could
implement from XP's behaviour but a complete Microsoft runtime library (Microsoft redistributes
it with Visual C++ 6.0). Like GDI+, it is Microsoft's file, so it comes from the user's own XP
SP3 media: `tools/xp_system_payload.py <XP SP3 CD .iso | CD folder | XP SP3 system32>` takes
`I386\MSVCP60.DL_` (expanded) or the system32 copy, checks it is an x86 image whose
FileVersion starts with 6., and writes `build/xp_system/` (git-ignored); `build/
assemble_package.sh` puts it in the package's `xpsys\`; the installer (`exwrapsetup.c`,
Section 10c, step 1c) puts it into system32. Checked against a stock Windows 2000 SP4: every
function XP SP3's msvcp60.dll imports exists there (76 from msvcrt.dll 6.1.9844.0, 20 from
kernel32.dll), and the file is not in Windows File Protection's list (sfcfiles.dll), so WFP
leaves it alone.

**A shared DLL, handled as one.** Many programs' installers put their own msvcp60.dll into
system32. The installer follows the convention every Windows 2000 installer is expected to follow
for such files (Windows Installer's SharedDllRefCount, InstallShield, the Visual C++
redistributables): a copy of the same or a newer version already there is kept (it is never
downgraded), an older one is updated (the newer runtime serves that program too; an in-use copy
is renamed aside and replaced live); `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\SharedDLLs`
counts the file's users under its full path -- ExWrapper adds its one reference once (an upgrade
keeps the one it holds) and counts a copy it found there without a count as one more user, its
owner -- and the uninstaller gives the reference back and removes the file only when no user
remains (a count that has gone missing keeps the file: nothing then says no other program needs
it). The names ExWrapper holds a reference for are recorded under `HKLM\SOFTWARE\ExWrapper`
(`XpSysFile<n>`, `XpSysFileCount`); a file a later package no longer carries has its reference
given back at the upgrade. File names are compared with a locale-independent ASCII case fold
(`WSameFileName`), not `lstrcmpiW`, whose comparison follows the user's locale (Turkish I).

**Checked on Windows 2000.** With XP SP3's msvcp60.dll in system32, `OFFSMOKE /load
INKOBJ.DLL` succeeds (INKOBJ.DLL at 0x49a90000, bringing in MSVCP60.dll, ATL.DLL, ole32, oleaut32
with ExOleaut, and gdiplus.dll from WinSxS through the system default activation context).
Upgrade acceptance run #17 (2026-12-08): the installer's transcript shows "Installing the
Windows XP system files Windows 2000 does not have... msvcp60.dll 6.2.3104.0 ... Done", phase B
finds the file byte-for-byte as shipped, SharedDLLs holds `C:\WINNT\system32\msvcp60.dll` =
1 and the record `XpSysFile0 = msvcp60.dll`; CRYPT32 26/26, OLEI8 6384/6384, AESPROV 20/20,
FILECOPY 15/15, 9 of 10 applications start.

**OneNote's crash report is a separate defect.** The ink load failure was first taken for the
cause of the crash report OneNote shows in every acceptance run since #11 ("Microsoft OneNote
has encountered a problem and needs to close."): on a copy of the run #16 system, OneNote ran
without a crash report once msvcp60.dll was there. Run #17 shows the crash report with msvcp60.dll
installed: that copy had already been through OneNote's first start (its notebook existed),
and the crash belongs to the first start. Every upgrade run starts from the run #5 master, on
which OneNote never got past "OneNote cannot create all of the initial sections"; in runs #11
to #17 it creates its notebook ("Opening notebooks on this computer...", then its window "OneNote
keeps track of stuff at Work, Home, or School") and the crash report follows within half a
minute. Its trace is under way on the first-start state (a fresh copy of the run #5 master,
ExWrapper upgraded, OneNote started alone under the tracer). Found and fixed: see the next
section.

**Ink analysis:** IACOM2.DLL (ink analysis, Office's own) imports `faultrep.dll`
(`ReportFault`, Windows XP's error reporting), which Windows 2000 lacks -- see "Windows XP's error
reporting for Office's ink analysis" below.

### Office 2010: OneNote's crash report on closing — Windows 2000's MLang heap (2026-12-08)

**Where it crashes.** The per-process tracer saw nothing wrong: ONENOTE.EXE reaches
`ExitProcess` normally, and the report ("Microsoft OneNote has encountered a problem and needs to
close") is shown by DW20.EXE, which Office's own exception filter starts and which then restarts
OneNote. A system-wide crash catcher (`harness/capture_crashes.py`: kernel32!
UnhandledExceptionFilter, the first-chance fatal exceptions through ntdll!
KiUserExceptionDispatcher and every CreateProcess, in all processes, through the QEMU gdb stub)
caught it inside OneNote's exit: an access violation reading 0x06881ED0 at
**fpsrvutl.dll+0x88470**, with the call chain MSVCR90's `exit` -> kernel32!ExitProcess ->
ntdll!LdrShutdownProcess -> fpsrvutl.dll's DLL_PROCESS_DETACH -> its C++ static destructors.
The register dump names the object: esi points at a static object of fpsrvutl.dll holding
{ the module handle of mlang.dll (0x75D50000), the interface 0x06881ED0, the interface
0x06881F10 }; the destructor (FUN_3f968466 in Ghidra) calls Release on the two interfaces and then
FreeLibrary(mlang.dll), and the first Release faults reading the object's vtable pointer.

**Why on Windows 2000 only.** The interfaces are MLang objects (Internet Explorer's
multi-language component, mlang.dll). Windows 2000's MLang (mlang.dll 5.00.3700.6655, SP4)
allocates every object through its operator new from a **private heap** it creates on first use
(`HeapCreate(0, 0, 0)`, then `HeapAlloc`), and its DLL_PROCESS_DETACH destroys that heap
unconditionally -- also when the detach is part of process termination (FUN_75d557f0: the only
`HeapDestroy` call in the DLL). Windows XP's MLang (6.00.2900.5512) has the very same detach
routine (FUN_75cf17f3: the same three critical sections, then `HeapDestroy` of the heap in the
same slot if there is one) but never creates that heap: it imports no `HeapCreate` and allocates
from the C runtime's heap (`malloc` in msvcrt; its attach probes it with `malloc(2)` / `free`
where Windows 2000's probes its own heap). So on XP nothing is destroyed at detach and an MLang
object stays valid until the process is gone, whatever order the detaches run in. The loader detaches DLLs in reverse order
of initialization; fpsrvutl.dll loads mlang.dll after it initialized itself, so mlang.dll detaches
first -- on Windows 2000 its heap, with the objects fpsrvutl.dll still holds, is gone by the time
fpsrvutl.dll's destructor releases them. It happens whenever OneNote closes after a session that
created those MLang objects (its first start, which creates the first notebook, always does).
The critical sections MLang deletes at its detach are not the difference (XP's MLang deletes the
same ones); only the heap is.

**The correction (ExKernel, `modules/exkernel/exkernel_shutdown.c`; ExNtdll).** Two pieces of
Windows XP's process-shutdown semantics, at the kernel32 -> ntdll loader boundary where
ExKernel's loader layer already works (it interposes on kernel32's import of
ntdll!RtlCreateProcessParameters and ntdll!LdrLoadDll; started in every process the ExCompat
resident reaches):
  1. **"Shutdown in progress" from XP's point.** kernel32 starts loader shutdown by calling
     ntdll!LdrShutdownProcess (from ExitProcess, also for the last thread's ExitThread); XP's ntdll
     marks shutdown as in progress right there, before the first DLL_PROCESS_DETACH, and
     `RtlDllShutdownInProgress()` reports it. Windows 2000 keeps that flag private and exports no
     `RtlDllShutdownInProgress`; ExNtdll implements the export, until now from its own
     process-teardown detach only -- too late for every DLL detached before ExNtdll. ExKernel now
     interposes on kernel32's import of LdrShutdownProcess (kernel32's import table, in memory) and
     reports the start of shutdown to ExNtdll (`ExNtdllNoteLoaderShutdown`, an ExWrapper-internal
     export) before calling the genuine routine, so every DLL's detach sees TRUE, as on XP.
     ExNtdll's own detach stays as the fallback for a process the layer does not run in.
  2. **Windows 2000's MLang keeps XP's object lifetime.** mlang.dll's import of
     kernel32!HeapDestroy is pointed (in memory) at `ExKernelMlangHeapDestroy`: while the process
     is ending (after LdrShutdownProcess began) it leaves the heap to the destruction of the
     process, which releases every heap the process has -- so MLang's objects stay valid until the
     process is gone, as XP's do; whenever else mlang.dll destroys its heap (a FreeLibrary while
     the process goes on) the genuine HeapDestroy runs, as always. Applied only to an mlang.dll of
     that private-heap design (it imports both HeapCreate and HeapDestroy from kernel32; XP's
     MLang imports no HeapCreate), only once its imports are resolved, whether it was loaded with
     the process (checked when the layer starts) or later: every successful LoadLibrary through the
     layer (not DONT_RESOLVE_DLL_REFERENCES) is followed by `ExKernelApplyModuleFixups`, which keeps
     the caller's last-error value.

**Checked.** `test/host/exsxs_hosttest.py` (ASan + UBSan, 32-bit; 208 checks, 12 new): the
synthetic kernel32 gains an ntdll!LdrShutdownProcess import, interposed at INIT and nothing else
touched; LdrShutdownProcess through kernel32's slot reports to ExNtdll before the genuine routine
runs; a synthetic mlang.dll in Windows 2000's design (KERNEL32 imports HeapDestroy, HeapFree,
HeapCreate, HeapAlloc) loaded with the process is corrected at INIT, one loaded later after its
LoadLibrary (not after a DONT_RESOLVE_DLL_REFERENCES load), XP's design (HeapDestroy alone) never;
the correction is applied once (the genuine target is never the hook); while the process runs
HeapDestroy reaches the genuine routine, during shutdown it does not; the loader's last error
survives. Upgrade acceptance run #18 (2026-12-08): OneNote creates its first notebook, opens
"OneNote keeps track of stuff at Work, Home, or School" and **closes without a crash report** (runs
#11 to #17 showed one every time); AESPROV 20/20, FILECOPY 15/15, CRYPT32 26/26, OLEI8 6384/6384,
9 of 10 applications start (PowerPoint: the DirectX 9.0c prerequisite).

### Internet Explorer's feature control (ExUrlmon) and SHRegGetValue (ExShlwap), from XP SP3 (2026-12-09)

**What was missing.** Outlook's Social Connector (SOCIALCONNECTOR.DLL) imports urlmon
`CoInternetSetFeatureEnabled` statically -- without it the add-in does not load -- and InfoPath
delay-imports it. Feature control came with Internet Explorer 6 SP2 (Windows XP SP2); no
Internet Explorer for Windows 2000 has it, not even 6 SP1.

**ExUrlmon** (`modules/exurlmon/exurlmon_feature.c`) is the family as Windows XP SP3's urlmon.dll
6.0.2900.5512 has it, reverse engineered (CoInternetSetFeatureEnabled 0x7e20ff3d,
CoInternetIsFeatureEnabled 0x7e1e27c0, CoInternetIsFeatureEnabledForUrl 0x7e1ebb5e, the loader
0x7e1e18d0 with its two readers 0x7e20d31d / 0x7e1e6b17, the table 0x7e1e6c45, DllMain
0x7e1e17fb / 0x7e1e1877):
- nineteen features (0..18); E_FAIL for FEATURE_TABBED_BROWSING (19) and later, as XP SP3 with
  IE 6 answers -- the Social Connector asks for one of those and expects exactly that;
- the process settings, each thread's word (bits 0..18) and five zone switches (bits 31..27,
  SET_FEATURE_ON_THREAD_<zone>), which are FEATURE_PROTOCOL_LOCKDOWN's per-zone settings: a
  thread's word copied from the process settings has all five on when protocol lockdown is on;
- loading as XP's loader does: on the first call from any entry point, and in DLL_THREAD_ATTACH
  (which also hands a starting thread the process settings) -- the thread that loads gets the
  settings; a thread that was already running when the module was loaded and does not load
  them has none, as on XP, whose DllMain process attach gives the loading thread nothing;
  without a lock, since XP's takes none and a lock taken under the loader lock could deadlock;
- the registry: HKLM then HKCU Policies (REG_SZ "0"/"1"), then HKCU and HKLM
  `...\Internet Explorer\Main\FeatureControl\<FEATURE>` (REG_DWORD 0/1), the program's value
  before "*", HKCU skipped with Security_HKLM_only = 1; defaults inside Internet Explorer's
  own processes (iexplore.exe, explorer.exe) and outside them from XP's table. Each value is
  read with SHRegGetValueW with exactly XP's arguments (SRRF_RT_REG_SZ into room for one
  character and its terminator, SRRF_RT_REG_DWORD into a DWORD), so what counts as an answer
  is XP's decision;
- CoInternetIsFeatureEnabledForUrl: the feature's URL action (0x2100..0x2102, 0x2000) asked of
  the given security manager or a default one made through the machine's own urlmon.dll, with
  PUAF_NOUI; the feature's Internet Explorer default when the security manager fails (Internet
  Explorer 6 SP1 does not know the three actions IE 6 SP2 added, so for those it always does).
On Windows 2000 no system code consults the settings (XP's urlmon and mshtml do): they are what
a program reads back, which is what Office does with them.

**SHRegGetValueW / SHRegGetValueA** (`modules/exshlwap/exshlwap_regget.c`) are now Windows XP
SP3's algorithm (shlwapi.dll 6.0.2900.5512: SHRegGetValueW 0x77f6431f, SHRegGetValueA
0x77f7002a, the checks 0x77f64203 / 0x77f642cb / 0x77f644d8, the fix-ups 0x77f642f0 /
0x77f66af9 / 0x77f738f3 / 0x77f685fb / 0x77f68695 and their ANSI twins), written once over a
character-set description. The earlier implementation differed in ways a caller sees: a size
query (no buffer) did not count room for the terminator(s); a string read without one was
returned unterminated; SRRF_RT_REG_SZ | SRRF_RT_REG_EXPAND_SZ without SRRF_NOEXPAND was accepted
(XP refuses REG_EXPAND_SZ among the accepted types while expansion is on unless every type is
accepted); the SRRF_RM_* boot-mode restriction was ignored; SRRF_ZEROONFAILURE did not zero
after ERROR_MORE_DATA; the ANSI form converted wide data itself instead of RegQueryValueExA.
One XP defect is corrected and documented: a REG_MULTI_SZ whose data ends in "\0x" gets one
terminator from XP where two are missing (XP computes "last != 0" + "second-to-last != 0"),
leaving a list that is not double-terminated; ExShlwap adds both. ExUrlmon imports
SHRegGetValueW from ExShlwap.dll itself (not through shlwapi's forwarder), so feature control
never depends on the state of the augmented shlwapi.dll.

**How it is verified (host).** `test/host/exshlwap_hosttest.py` runs XP's own shlwapi.dll and the
shipped ExShlwap.dll side by side in the Unicorn emulator over one model of the registry, the
environment and the boot mode: ~103,000 systematic and 6,000 random calls (every value kind and
size, every restriction, NOEXPAND / ZEROONFAILURE / boot modes, no buffer / no size / no type,
buffers of every size around the value, invalid keys), comparing the status, type, size, the
whole buffer and the bytes after it, heap and key balance. `test/host/exurlmon_hosttest.py` runs
XP's urlmon.dll on XP's own shlwapi.dll (`PeEmulator.link` binds one image's imports to
another's exports, as the loader does) beside ExUrlmon on ExShlwap: defaults for a dozen program
paths, process/thread/zone sequences, URL policies over a stand-in security manager, every
registry value kind in each key, precedence and Security_HKLM_only, and 400 random registries
with 40-step call sequences across four threads -- every answer identical. Both suites were
checked to catch deliberately broken builds (`EXW_EXSHLWAP`, `EXW_EXURLMON`).

**Internet Explorer 6 SP1 is now ExWrapper's prerequisite.** It replaces shlwapi.dll and
urlmon.dll; requiring it means the augmentation is applied to its files after its setup has run.
Its shlwapi.dll already has twelve of the 27 functions the recipe forwards (StrCmpLogicalW,
StrToInt64ExW/A, SHCreateStreamOnFileEx, StrChrNW, ...) and its urlmon.dll has CreateURLMonikerEx
(the same function as XP SP3's, the same flag handling): the augmenter keeps Internet
Explorer's own and moves the forwards whose recipe ordinals its larger export tables already use
(`test/host/exaugment_hosttest.py` applies the committed recipe to Internet Explorer 6 SP1's
files: 15 forwards added and 12 native in shlwapi, 4 added in urlmon, every original export and
section unchanged).

### What Internet Explorer 6 SP1 changes in Windows 2000, and what that means for ExWrapper (2026-12-09)

Internet Explorer 6 SP1 is ExWrapper's prerequisite, so every ExWrapper machine runs its files.
The two test-lab masters -- Windows 2000 SP4 + Rollup 1 (`w2kclean-ru1.img`) and the same machine
after `ie6setup.exe /Q:A /R:N` (`w2kclean-ru1-ie6sp1.img`, `harness/make-ie6sp1-master.sh`) -- were
compared file by file (the Windows folder, system32, dllcache, inf, Program Files\Internet
Explorer and Common Files): Internet Explorer 6 SP1 replaces 79 files in system32 (the same 79 in
dllcache) and adds 9, none of them a kernel, driver or core system DLL.

- **shell32.dll is not replaced** (Rollup 1's 5.0.3900.7032 stays) -- nor is any other system DLL
  ExWrapper augments except two: **shlwapi.dll** (5.0.3900.7032 -> 6.0.2800.1106) and
  **urlmon.dll** (5.0.3824.700 -> 6.0.2800.1106). The augmenter applies the recipe to Internet
  Explorer's files: it keeps the twelve functions Internet Explorer's shlwapi already has and moves
  forwards whose ordinals its larger export tables use (`test/host/exaugment_hosttest.py`); the
  acceptance runs augment both, and the uninstaller gives back Internet Explorer's own copies
  (runs #21 and #22, both clean).
- **mlang.dll** 5.0.3700.6655 -> 6.0.2800.1106: Internet Explorer 6's MLang imports only
  `HeapDestroy` from kernel32 -- Windows XP's design, objects that outlive the DLL's detach. ExKernel's
  MLang correction (`exkernel_shutdown.c`, "OneNote's crash report on closing") applies only to
  Windows 2000's private-heap design (HeapCreate and HeapDestroy both imported), so on an
  Internet Explorer 6 SP1 machine it finds nothing to correct and stays out of the way.
- **comctl32.dll** 5.81.3502.6601 -> 5.81.4916.400: the same 179 exports; DPA/DSA, the window
  subclassing and MRU functions are still ordinal-only there. The augmented comctl32 gives them
  Windows XP's names (2026-12-09: "Office 2010 looks XP-era functions up at run time"); the
  installer augments Internet Explorer's copy, as it does shlwapi and urlmon.
- **wininet.dll** 5.0.3826.1800 -> 6.0.2800.1106: gains `InternetGetCookieExW` / `ExA`,
  `InternetSetCookieExW` / `ExA` and the per-site cookie and privacy functions -- the wininet
  function Office delay-imports (`InternetGetCookieExW`) is native now.
- mshtml, shdocvw, browseui, jscript / vbscript (5.6), the Windows Script Host, inetcpl, wab32 and
  the rest of Internet Explorer are 6.0.2800.1106 (InfoPath's "requires Internet Explorer 6"
  prerequisite is met); `msxml3a.dll` (8.20.8730.1), `mstime.dll`, `browsewm.dll`, `msratelc.dll`,
  `setupwbv.dll`, `wshcon.dll`, `csseqchk.dll` and `updcrl.exe` are added.
- One file goes back: Internet Explorer 6 SP1 installs **cryptdlg.dll 5.0.1558.4434** over Rollup
  1's 5.0.1558.6608 (and in dllcache). ExWrapper does not touch that file; Internet Explorer 6
  SP1's later security updates replace it.

### Outlook's and SharePoint Workspace's password prompt: Windows XP's credui.dll and the Credential Manager helpers; Outlook's GetBestInterfaceEx (2026-12-09)

**How it was found.** An import audit of every Office 2010 binary against Windows 2000 SP4 +
Update Rollup 1 + Internet Explorer 6 SP1 with ExWrapper installed (the machine's system32
overlaid by the augmented DLLs and the xpsys payload; static and delay-load imports) left three
gaps on paths the acceptance run does not walk:
* `credui.dll` -- the whole DLL: Outlook's MAPI layer (`OLMAPI32.DLL`) delay-loads
  `CredUIPromptForCredentialsW`, SharePoint Workspace (`GROOVE.EXE`) the same and two Vista
  functions it calls only on Vista. Windows 2000 has no credui.dll, so the moment a server asks
  Outlook for a password the delay-load fails and Outlook ends.
* `iphlpapi.dll!GetBestInterfaceEx` -- delay-loaded by `OLMAPI32.DLL` beside Windows 2000's own
  connection functions.
* `activeds.dll` ordinal 30 (`SecurityDescriptorToBinarySD`) -- delay-loaded by InfoPath
  (`IPEDITOR.DLL`, `IPDESIGN.DLL`); fixed since: "InfoPath reads a directory object's security
  descriptor" (ExAds) below.

**credui.dll.** A whole Windows component (the dialog, its credential control, smart-card and
certificate support), so -- like `faultrep.dll` -- it comes from the user's own XP SP3 media:
`tools/xp_system_payload.py` takes `credui.dll` 5.1.2600.5512 into `xpsys\`, and the installer puts
it into system32 as a shared file (SharedDLLs, removed at uninstall only when no other program
counts on it). Its dialog resources are in the file, so media in the machine's language gives the
dialog in that language. Checked against Windows 2000: every import exists except three in
advapi32 -- `CredpConvertCredential`, `CredpConvertTargetInfo`, `CredpDecodeCredential` -- and the
delay-loaded `secur32!SetContextAttributesW`, which credui calls only when the caller passes an
SSPI context (Outlook passes NULL: `pContext` is "reserved, must be NULL" in XP's documentation).
Its isolation-aware Common Controls 6 manifest resolves through ExKernel's Side-by-Side, which
satisfies `Microsoft.Windows.*` assemblies Windows 2000 does not have with the system's own DLLs,
so the dialog uses Windows 2000's comctl32 (`ComboBoxEx32` for the user name, registered through
the `InitCommonControlsEx` credui calls).

**The Credential Manager helpers (ExAdvapi, `modules/exadvapi/exadvapi_credp.c`).** Reverse
engineered from XP SP3's advapi32.dll 5.1.2600.5512 (Ghidra; exception handlers disassembled):
* `CredpConvertCredential(conversion, secretHandling, credential, &result)` (0x77e17808, sizing
  0x77e174c9, copying 0x77e1756e) copies a CREDENTIAL with everything it points at into one
  `LocalAlloc(LMEM_ZEROINIT)` block: the 0x38-byte "encrypted credential" header (the CREDENTIAL
  plus the secret's plaintext size), the secret and every attribute value padded to 8 bytes, the
  attribute array, then TargetName, Comment, TargetAlias, UserName and the keywords, the total
  rounded to 8. Conversion 1 / 2 / 3 = Unicode->ANSI / ANSI->Unicode / Unicode->Unicode, through
  ntdll's counted-string routines (`RtlUnicodeStringToAnsiString` & co., MaximumLength 0xFFFF),
  sized with `RtlxUnicodeStringToAnsiSize` / `RtlxAnsiStringToUnicodeSize` on a double-byte system
  (`NlsMbCodePageTag`) -- the system code page decides the bytes, as on XP, on every language
  edition. Secret handling 0 = encrypt (`CredpEncodeCredential`; its failure is
  ERROR_INVALID_PARAMETER), 1 = decrypt (the result ignored), 2 = keep, other =
  ERROR_INVALID_PARAMETER -- checked only when there is a secret. Errors free the block and
  return NULL.
* `CredpConvertTargetInfo(conversion, targetInfo, &result, &resultSize)` (0x77e178a9): the 0x28
  header, the credential-type array, the seven names; no padding; the size reported.
* `CredpEncodeCredential` / `CredpDecodeCredential` (shipped earlier) use SystemFunction040/041
  (RtlEncryptMemory / RtlDecryptMemory) with option 1 -- RTL_ENCRYPT_OPTION_CROSS_PROCESS (the
  earlier code called it "same logon"; the value was right, the name is corrected).
* Caller memory: XP reads the caller's structures inside `__try`; its handlers return
  ERROR_INVALID_PARAMETER. CredpConvertTargetInfo's frees the block; CredpConvertCredential's
  does not, so a fault in its copying pass leaves the half-built block in `*result` for the caller
  to free (credui does, scrubbing the secret first). ExWrapper has no C runtime and so no
  compiler `__try` (Windows 2000 exports the 32-bit handler only from msvcrt); the same outcomes
  come from kernel32's `IsBadReadPtr` / `IsBadStringPtr` before each read XP makes, in the pass
  XP makes it. XP adds the sizes in 32 bits and would wrap (then overrun a small block) for sizes
  past 4 GB; ExAdvapi sums in 64 bits and reports such a block as the allocation failure it is.

The augmented advapi32.dll forwards all four (`forward 1129..1132 pin Credp*`). Validated:
* host: `test/host/exadvapi_credp_hosttest.py` -- the module under AddressSanitizer +
  UndefinedBehaviorSanitizer against an independent model of XP's code, byte for byte: every
  conversion on single- and double-byte code pages, the secret handlings, every failure and
  unreadable-memory path (404 checks; all 55 mutants of the source caught).
* target: `test/creduitest.c` (GOFFAES3 runs it) -- the same 21 verdicts on Windows XP SP3 (its
  own advapi32 and credui) and on Windows 2000 + ExWrapper (upgrade acceptance run #27): block
  sizes and the place of every copied part, RtlEncryptMemory / RtlDecryptMemory round trips with
  the cross-process option, the unreadable-memory answers ("block left to the caller", the size
  already reported), credui.dll loading from system32, `CredUIParseUserName` ("DOM\alice", a UPN
  kept whole, a bare name ERROR_INVALID_ACCOUNT_NAME), `CredUIConfirmCredentials` for a target never
  prompted for (ERROR_NOT_FOUND), and `CredUIPromptForCredentials` as Outlook calls it (generic
  credentials, `CREDUI_FLAGS_DO_NOT_PERSIST`): a helper thread finds the dialog, types a user name
  and a password, presses OK, and the call returns them.

**GetBestInterfaceEx (ExWsock, `modules/exwsock/exwsock_bestinterface.c`).** XP SP3's iphlpapi
5.1.2600.5512 (0x76d6a35b): the address must be readable for 16 bytes (else
ERROR_INVALID_PARAMETER); AF_INET goes to `GetBestInterface` with sin_addr; AF_INET6 must be
readable for 28 bytes, an IPv4-mapped address (::ffff:a.b.c.d) goes to `GetBestInterface` with its
IPv4 part, any other IPv6 address is ERROR_NOT_SUPPORTED (no IPv6 stack -- Windows 2000 has none)
with a writable index pointer and ERROR_INVALID_PARAMETER without one; other families
ERROR_INVALID_PARAMETER. Forwarded by the augmented iphlpapi.dll (`forward 119 any`). Host test
27 checks, 6 of 6 mutants caught; on target `test/iphlpapitest.c` gives the same 8 verdicts as XP.

**Still open (RE done, deferred, not stubbed):**
* credui's own Credential Manager mode. credui binds 14 Cred* functions with `GetProcAddress` and
  uses the Credential Manager only when all are there; Windows 2000 + ExWrapper lacks four --
  `CredGetSessionTypes`, `CredGetTargetInfoW`, `CredReadDomainCredentialsW`,
  `CredWriteDomainCredentialsW` (on XP these are RPC calls into lsass's credential manager,
  `lsasrv.dll`) -- so credui prompts and returns what was typed but does not save or pre-fill
  credentials itself ("Remember my password"). Outlook does not ask it to: it passes
  `CREDUI_FLAGS_DO_NOT_PERSIST` and keeps the password in its own profile. Faithful versions need
  lsasrv's session-type policy, target-information cache and domain-credential matching on top of
  ExAdvapi's store.
* `secur32!SetContextAttributesW`: reached only with an SSPI context (above).
* `activeds.dll` ordinals 29 / 30 (`BinarySDToSecurityDescriptor`, `SecurityDescriptorToBinarySD`):
  done since -- Windows XP's whole conversions in ExAds, see "InfoPath reads a directory object's
  security descriptor" below.

### Office 2010: Publisher cannot create a publication and its automation server closes at once -- Windows XP's STGOPTIONS version 2 (ExOle) (2026-12-09)

**How it was found.** The document round trips through the applications' own automation
(`diagnostics/OFFDOC.src.vbs`, run by OFFCHECK step 3b; see below) failed for Publisher:
`CreateObject("Publisher.Application")` ended with RPC_E_DISCONNECTED (0x80010108) -- MSPUB.EXE,
started by COM with `/Automation -Embedding`, closed itself about 3 s later with exit code 0;
attaching to a Publisher started by hand worked. Live on the guest (gdb on QEMU's stub, breakpoints
filtered to MSPUB.EXE by EPROCESS name):
* the end was Publisher's own: user32!PostMessageA(main window, WM_CLOSE) from its start-up routine
  (MSPUB+0x173E92, the WinMain step that builds the frame), posted because the step at MSPUB+0x25D36
  returned a failure;
* a breakpoint on the return address of every call that step makes, and on MSO's failure tagger
  (MSO.DLL ordinal 8559: HRESULT + four-character tag), named the chain: MSPUB+0x59766(1, 0) -- the
  first blank publication, which an automation start makes at once (an interactive start shows the
  template gallery and makes none) -- -> MSPUB+0x57767 -> MSPUB+0x561E3 -> MSPUB+0x5468E returned 14
  (0x80FF0009, tag `sjue`) because MSPUB+0x56640 could not create the publication's scratch
  compound file;
* that routine calls MSO ordinal 9617 through Publisher's delay-load table, which resolves to
  ole32!StgCreateStorageEx: `StgCreateStorageEx(NULL, STGM_DELETEONRELEASE | STGM_SHARE_EXCLUSIVE |
  STGM_READWRITE, STGFMT_DOCFILE, 0, {usVersion 2, reserved 0, ulSectorSize 512,
  pwcsTemplateFile NULL}, NULL, IID_IStorage, &storage)` -> **0x80030057 (STG_E_INVALIDPARAMETER)**.
So Publisher could make no publication on Windows 2000: each one gets such a scratch file (one
call per publication on the acceptance run's trace), and saving goes through version-2 calls too
(its `pubNN.tmp` save file).

**Windows XP and Windows 2000.** STGOPTIONS version 1 (Windows 2000) is `{usVersion, reserved,
ulSectorSize}`; Windows XP added version 2, which appends `pwcsTemplateFile` -- a file whose EFS
encryption the new compound file takes over. Reverse engineered (Ghidra + disassembly of the cold
blocks):
* Windows 2000's ole32 5.0.2195.7034 checks the block at 0x7CE2AF93: `usVersion` must be **1**
  and `reserved` 0; creating, the sector size is 512 (any format) or 4096 (compound files only);
  opening, the format must be STGFMT_DOCFILE. It always probes the block (IsBadReadPtr, 4 bytes).
* Windows XP SP3's ole32 5.1.2600.5512, StgCreateStorageEx 0x7753B9C0 / StgOpenStorageEx 0x7754ED80
  / the block check 0x7753BB01: versions 1 **and 2**; version 2 is for compound files only, and
  opening, its template must be NULL; the template name is probed only when XP's
  pointer-validation compatibility flag (PEB+0x1D8 bit 0x80) is set, as is everything else. The
  checks run in this order: result pointer (cleared), security descriptor, name (opening), the
  attributes (0x7753AB34: none, except FILE_FLAG_NO_BUFFERING for a compound file), the access mode
  (0x7753AB58), sharing and transactions (0x775036CA), then the block. Windows 2000's routines for
  the attributes, the access mode (0x7CE3CA90) and sharing (0x7CE3DCC9) are XP's, rule for rule.
  Then, creating a compound file with a version-2 block that names a template: GetFileAttributesW
  on it (a failure is the call's HRESULT); an EFS-encrypted template makes XP create the new file
  with `DuplicateEncryptionInfoFile(template, name, STGM_CREATE ? CREATE_ALWAYS : CREATE_NEW,
  FILE_ATTRIBUTE_NORMAL, NULL)` and pass attribute 0x4000 down, so its docfile layer builds the
  compound file in that file instead of deleting it first (0x77539917).
* Opening with a block, both systems write the compound file's sector size back into it
  (Windows 2000 0x7CE85BE9, XP 0x7756C60B).

**The fix (ExOle, `modules/exole/exole_storage.c`, checks in `exole_stgcheck.c`).** The augmented
ole32.dll redirects StgCreateStorageEx and StgOpenStorageEx to ExOle (`redirect`), the genuine
routines staying at the ordinal-only aliases 1100 and 1101 (`tools/augment_sysrepl_office.py`,
OLE32_REDIRECTS; the recipe gains `alias 1100/1101` and the two redirects). A call without a block,
with an unreadable block or with any version but 2 goes to the genuine routine unchanged -- both
systems answer those alike. A version-2 call is checked as XP checks it, in XP's order, then handed
to the genuine routine as the version-1 equivalent (the same sector size, all either system takes
from the block for these calls); opening, the sector size reported back is copied into the
caller's block. The template step follows XP: a missing template's error; an unencrypted one
changes nothing (Word's 97-2003 save passes the document itself as the template -- traced on the
acceptance run: `~WRDnnnn.tmp`, simple mode, template = the document); an EFS-encrypted one gives
the new compound file its encryption. Windows 2000's docfile code deletes an existing file before
it builds a compound file, and its own `DuplicateEncryptionInfoFile(source, destination)` takes an
existing destination only (re-creating it empty with the source's encryption -- measured on the
guest), so ExOle reaches XP's result in steps Windows 2000 supports: the file created as XP would
(CREATE_ALWAYS / CREATE_NEW), encrypted like the template with Windows 2000's
DuplicateEncryptionInfoFile, then
* simple mode (Word's call): the genuine routine creates the compound file in it -- Windows 2000's
  simple-mode creation (0x7CE2C716) opens with CREATE_ALWAYS and deletes nothing, so it writes in
  place and the file stays encrypted, as on XP;
* otherwise: the genuine routine builds an empty compound file of the requested sector size in a
  scratch file (ole32's own "~DF" temporary-file convention), ExOle copies it into the encrypted
  file (EFS encrypts what is written) and opens it with the caller's mode minus the creation flags.
  STGM_CONVERT changes nothing, as on XP (measured: S_OK, no "CONTENTS" stream).

**Documented difference:** STGM_DELETEONRELEASE together with an EFS-encrypted template is refused
with STG_E_INVALIDFLAG (XP creates it): a storage deleted on release can only come from a creation,
and Windows 2000's non-simple creation deletes the encrypted file first -- refusing is chosen over
an unencrypted scratch copy of protected data. No Office call seen uses that combination (Publisher's
scratch files name no template).

**Validated.**
* host: `test/host/exole_storage_hosttest.py` -- ExOle's checks against XP SP3's own routines
  (0x7753AB34, 0x7753AB58, 0x775036CA, 0x7753BB01) run in the Unicorn emulator: every combination of
  the 14 mode flags the rules read (16384 modes, creating/opening, root or not), every undefined bit,
  random modes, the attributes for every format, and the STGOPTIONS space (versions, `reserved`,
  sector sizes, NULL / readable / unreadable blocks and templates, formats, creating/opening), with
  XP's pointer validation on and off: 113451 checks identical; mutants caught.
* target: `test/stgoptstest.c` (GOFFAES3 runs it): the same 25 verdicts on Windows XP SP3 and on
  Windows 2000 + ExWrapper (24 identical answers plus the documented refusal) -- version-2 creation,
  reading back, the sector size reported (512 and 4096), Publisher's own scratch-file call (deleted
  on release), XP's refusals and its order of checks, the template files (missing: 0x80070002;
  plain; EFS-encrypted, normal and simple mode -- encrypted, readable, reopened; existing name
  without STGM_CREATE: 0x80070050; STGM_CONVERT).
* acceptance (upgrade runs #29 and #30): OFFDOC 20/20, then 23/23 with the reopen checks --
  Publisher creates a publication through its automation interface, saves it as .pub (96768 bytes)
  and as PDF, opens it again and reads its text back, quits; Word and Excel save and reopen their
  2010 and 97-2003 files (PDF included, Excel's with the test printer); Access; an Excel chart. A
  trace of the run's calls into ExOle: Publisher's scratch files and save file (version 2, no
  template), Word's 97-2003 save (version 2, simple mode, the document as the template), and the
  opens of the .doc, the .xls and the publication (version 2, no template). The uninstall check
  on the run #29 machine restored ole32.dll with the other 18 originals ("the machine is as
  Windows had it").

**OFFDOC, and Excel's PDF.** `diagnostics/OFFDOC.src.vbs` drives Word, Excel, Access and Publisher
through their automation interfaces the way a macro or another program does: create, save in the
2010 and 97-2003 formats and as PDF, reopen and check, quit; an Excel chart (GFX.DLL) last.
PowerPoint is left out until DirectX 9.0c is installed. Excel lays its pages out with the default
printer's driver, so `ExportAsFixedFormat` fails with "unknown printer (check your Control Panel)"
(0x3EC) on any Windows without a printer -- Word does not need one. OFFCHECK.BAT therefore installs
Windows 2000's own "Generic / Text Only" printer on FILE: for the run (`printui.dll,PrintUIEntry`,
the driver from `%windir%\inf\ntprint.inf`) and removes it afterwards.

### Office 2010 looks XP-era functions up at run time: Windows XP's names for comctl32's and shell32's ordinal-only functions, and XP's IsValidDevmodeW (ExSpool) (2026-12-09)

**How the gaps were found.** A program that imports a function Windows 2000 lacks does not start
(the loader names the function), so every static gap shows itself. A function a program looks up
with GetProcAddress fails quietly, and the program takes whatever path it has for "not there".
Upgrade acceptance run #31 ran with a breakpoint on the failure branch of Windows 2000's
kernel32!GetProcAddress (kernel32 5.0.2195.7006, 0x7C590D0A: EDI holds the name or ordinal, [EBP+8]
the module) that logged each distinct failed lookup per process, through the whole run: 747 of them.
Most are lookups that fail on Windows XP as well -- the TAPI service providers' optional `TSPI_*`
entry points (tapisrv probes every one), names Windows Vista and later added (`Fls*`,
`RegisterApplicationRestart`, `WerRegisterFile`, `GetTickCount64`, `SetThreadPreferredUILanguages`,
`SHCreateItemFromParsingName`, `RegisterPowerSettingNotification`, ...), Office's own probes of its
executables (`GrooveChainCoCreateInstance`). Checked against Windows XP SP3's DLLs, the names XP
exports and Windows 2000 does not:

| Name | DLL | Who looks it up | Outcome |
|---|---|---|---|
| `SetWindowSubclass` | comctl32 | MSO.DLL: Word, Excel, PowerPoint, Access (32 times), Publisher, OneNote, InfoPath | **fixed: name for ordinal 410** |
| `SHRestricted` | shell32 | MSO.DLL: the same applications | **fixed: name for ordinal 100** |
| `IsValidDevmodeW` | winspool.drv | MSO.DLL: Word, Excel, PowerPoint, Publisher | **fixed: ExSpool** |
| `SetProcessDEPPolicy`, `GetSystemDEPPolicy` | kernel32 | every Office program; OneNote's launcher and MSOSYNC | left as is (below) |
| `FindActCtxSectionStringW` | kernel32 | the Visual C++ 2005/2008 runtimes in every process | deliberately not exported (see `tools/augment_sysrepl_office.py`) |
| `CredWriteDomainCredentialsW` | advapi32 | Windows XP's credui.dll (the CREDUI test) | the lsass-side Credential Manager work still deferred |
| `RtlGetUnloadEventTrace` | ntdll | Windows XP's dbghelp.dll in the MDUMP comparison | Windows 2000's loader keeps no unload trace; ExDbghelp reproduces XP's dbghelp *on Windows 2000* |

**comctl32: the function is there, the name is not.** MSO.DLL's subclassing wrapper (0x3904CCDC)
resolves `SetWindowSubclass` by name in `Comctl32.dll` through MSO's lazy loader (0x39028726, the
descriptor at 0x39303E6C), caches it at 0x3A046B40 and, when it finds nothing, returns FALSE
without subclassing -- so on Windows 2000 every window MSO subclasses went without its subclass
procedure. Windows 2000's comctl32 (5.81: 3502.6601 with Rollup 1, 4916.400 with Internet
Explorer 6 SP1) and Windows XP's system comctl32 (5.82.2900.5512) export the same 179 ordinals;
XP names 25 of them that Windows 2000 exports unnamed: `FreeMRUList` (152), `Str_SetPtrW` (236), the
DSA and DPA arrays (`DSA_Create` 320, `DSA_Destroy` 321, `DSA_GetItemPtr` 323, `DSA_InsertItem` 324,
`DSA_DeleteAllItems` 327, `DPA_Create` 328, `DPA_Destroy` 329, `DPA_GetPtr` 332, `DPA_InsertPtr` 334,
`DPA_SetPtr` 335, `DPA_DeletePtr` 336, `DPA_DeleteAllPtrs` 337, `DPA_Sort` 338, `DPA_Search` 339,
`DPA_EnumCallback` 385, `DPA_DestroyCallback` 386, `DSA_DestroyCallback` 388), the MRU lists
(`CreateMRUListW` 400, `AddMRUStringW` 401, `EnumMRUListW` 403) and the subclassing functions
(`SetWindowSubclass` 410, `RemoveWindowSubclass` 412, `DefSubclassProc` 413; `GetWindowSubclass`,
411, stays unnamed in XP's system comctl32 too). The fix is the ordinal-forwarding lesson above,
at the system DLL itself: the augmented comctl32 gets those 25 names, each pointing at the export
it already has -- the same code at the same ordinal, so GetProcAddress by the name and by the
ordinal return one address, exactly the layout of XP's DLL. The recipe's `name` edit
(`name 410 SetWindowSubclass`), which the installer's augmenter has applied since the install-time
augmentation (`modules/exsetupgui/exaugment.c`), is used for the first time; the build side gained
`extend_pe_exports.py`'s `ordinal_names` and `augment_sysrepl_office.py`'s ORDINAL_NAMES, and
comctl32 joins the augmented set (20, then 21 DLLs with winspool.drv). On a machine whose
comctl32 already has a name the augmenter leaves it, and an ordinal that is not an unnamed export
there is skipped, so the recipe fits every comctl32 5.8x.

**shell32: only SHRestricted.** XP's shell32 6.0 renumbered most of shell32's ordinal-only
exports: of the 149 XP names whose ordinals are unnamed in Windows 2000's shell32, most belong to
other functions there (XP's `DllCanUnloadNow` is ordinal 116; Windows 2000's 116 is something
else). A name may be given only where both binaries hold the same function at the ordinal;
`SHRestricted` at 100 is (since Windows 95), and it is the one Office looks up. The rest are
left: ExShell already serves the XP names Office imports (ILCreateFromPath and the others in
"Completed via ordinal-forwarding").

**ExComctl corrected.** ExComctl carried its own implementations of these 26 functions, written on
the belief that "Windows 2000's comctl32 predates" window subclassing. It does not: the functions
are all in Windows 2000's comctl32. With the names in comctl32 itself, a second implementation in
a process would be a hazard (a window subclassed through one SetWindowSubclass and passed on with
the other's DefSubclassProc), so ExComctl's exports are now forwarders to comctl32's own
functions by ordinal (`comctl32.#410` and so on: Windows 2000's loader resolves `#ordinal`
forwarders, ntdll 0x77F8C207). The module stays in the package so an upgrade over an earlier
ExWrapper and the uninstaller treat it as before.

**IsValidDevmodeW / IsValidDevmodeA (ExSpool).** MSO.DLL's DEVMODE check (0x3956A762) runs when
its "ValidatePrinters" option is on: the length check dmSize + dmDriverExtra <= size, then
`IsValidDevmodeW` through MSO's winspool table (slot 29, 0x3956A81D), then Office's own checks of
the members; it is how a printer DEVMODE stored in a document is checked before a printer driver
sees it. Windows 2000's winspool.drv has no such function. Windows XP's (winspool.drv
5.1.2600.5512; W 0x73006847, A 0x730151CB), reverse engineered: the DEVMODE and the size must
cover the fixed header (to dmFields: 0x4C / 0x2C) and dmSize + dmDriverExtra; dmSize itself must
cover the header; driver data needs a DWORD-aligned public part; every field claimed in dmFields
must lie inside dmSize (XP's table at 0x73006150 / 0x7301E800: each DM_* bit with the offset where
its member ends, in XP's order); then, inside XP's only `__try`, a device name -- and, with
DM_FORMNAME, a form name -- that has no NUL among its 32 characters (searched from the last back)
gets one in its last character. Failure is FALSE with ERROR_INVALID_DATA; an exception in the
guarded part makes its code the answer (FALSE, STATUS_ACCESS_VIOLATION for a page that cannot be
read or written); success leaves the last error alone. `modules/exspool/exspool_devmode.c` is that
code step for step; without a C runtime's `__try`, the guarded reads and the write ask
IsBadReadPtr / IsBadWritePtr first, character by character in XP's order, so a NUL found before
an unreadable character succeeds as on XP. The augmented winspool.drv (`.DRV`, which
`sysdll_recipe.py` now accepts) forwards both names to ExSpool (ordinals 285/286 after Windows
2000's table; XP's own 259/260 are other functions there).

**SetProcessDEPPolicy / GetSystemDEPPolicy: left as is.** ExKernel implements them for a system
without Data Execution Prevention (Windows 2000 has none: the policy is AlwaysOff, enabling fails),
but kernel32 does not forward them, and Office's answer to "not there" is the same as to "AlwaysOff"
-- it goes on without DEP. Exporting them would change no Office behaviour while exposing an
implementation not yet held to Windows XP SP3's own (its exact answers on a machine whose policy
is AlwaysOff); they stay ExKernel's until it is.

**The second trace: failed LoadLibrary (run #34).** The same run traced kernel32!LoadLibraryExW's
failure branch (0x7C59082D: ESI the status, [EBP+8] the name; LoadLibraryA/W and LoadLibraryExA
end there too) and recorded each caller. Office's processes fail to load only what they fail to
load on Windows XP as well: resource DLLs of languages not installed, a private usp10.dll in the
Office folder before the system's, the .NET runtime (`mscoree.dll`, which MSO tries for managed
add-ins: Windows XP has no .NET Framework of its own either), Vista's `dwmapi.dll`, and
PowerPoint's `d3d9.dll` (DirectX 9.0c, the user's prerequisite). One failure is Windows 2000's
alone: **Explorer cannot load SharePoint Workspace's shell extension, GROOVEEX.DLL**
(STATUS_DLL_INIT_FAILED, four times a session). A static initializer (0x4949BE88) stores
GetVersionExW's OSVERSIONINFOEXW and sets its "supported" flag only when 0x494992C3(0, 3) -- "Windows
XP with Service Pack 3, or later" -- is true; the DLL's DllMain (0x49462EAC) returns FALSE without
that flag. In Office's own processes the extension loads (a file dialog in Word, say), because
ExCompat raises the version their images see; Explorer is not an Office program, and ExCompat's
mechanism -- the version fields of the process's PEB, which every version API reads -- answers a
whole process, never one module in it: raising Explorer's would hand Windows XP's version to every
shell extension and to the shell itself. Fixed by answering the version per module (ExVersion,
next section).

Validated:
* host: `test/host/exaugment_hosttest.py` -- the installer's augmenter on each pristine DLL gives
  the build's exports (COMCTL32.DLL and WINSPOOL.DRV among them), and the committed recipe on
  Internet Explorer 6 SP1's own comctl32 names its code at the 25 ordinals (1396 checks);
  `test/host/exspool_hosttest.py` -- XP's winspool.drv and ExSpool.dll in one emulator, 53116
  DEVMODEs (every dmSize with each field, driver data, size arguments, names with and without NUL,
  random): result, last error and the whole buffer identical; XP's two tables found in ExSpool byte
  for byte; six mutants caught.
* target: `test/xpnamestest.c` -- on Windows XP SP3 32 of 32 (each name at its ordinal's address in
  comctl32.dll / shell32.dll; a window subclassed, its reference data updated and read, removed
  once; DPA/DSA; Str_SetPtrW; an MRU list -- MRUList "ab"; SHRestricted), on Windows 2000 +
  ExWrapper (upgrade run #32) the same 32 lines; with ExComctl's forwarders also checked on
  Windows 2000. `test/devmodetest.c` -- 27 of 27 on Windows XP SP3 (complete and broken DEVMODEs,
  the name fix-up, read-only pages and a device name across an unreadable page), the same verdicts
  on Windows 2000 + ExWrapper.
* acceptance: upgrade runs #32 and #33 (below in HANDOFF/STATUS.md); the uninstall check restores
  comctl32.dll and winspool.drv with the other originals.

### Office's modules outside Office: the Windows version answered per module (ExVersion) (2026-12-09)

**Two failures, one cause.** Office 2010's modules check the Windows version when they load, and
Office's modules are loaded by programs that are not Office:
* **Explorer and SharePoint Workspace's shell extension.** GROOVEEX.DLL's DllMain refuses anything
  older than Windows XP SP3 (the run #34 trace above: STATUS_DLL_INIT_FAILED, four times a session),
  so Explorer showed none of SharePoint Workspace's folder integration.
* **Simple MAPI.** A program sending mail -- Explorer's "Send To > Mail Recipient", any program
  calling `MAPISendMail`/`MAPILogon` -- loads mapi32.dll, which hands the call to the default mail
  client: with Outlook 2010, MSMAPI32.DLL and OLMAPI32.DLL, which delay-loads MSO.DLL. MSO.DLL's
  DllMain refuses anything older than Windows XP (0x3900531F -> GetVersionExW, 0x39005462: the
  platform must be NT and (major << 16) + minor at least 0x50001), so the load fails with
  ERROR_DLL_INIT_FAILED (1114) and OLMAPI32's delay-load helper raises 0xC06D007E, which ends the
  program sending the mail. Observed with a probe on a copy of the run #34 machine: `MAPILogon`
  (no logon interface) from a plain program -- "UNHANDLED exception 0xC06D007E ... delay-load of
  MSO.dll ... in olmapi32.dll", MSMAPI32 loaded, MSO.DLL not; `LoadLibrary("MSO.DLL")` from the
  same program: 1114.
In Office's own programs neither happens: ExCompat gives each of them Windows XP SP3 through the
version fields of its PEB. That is a whole program's version, and Explorer and a mail-sending
program cannot be given one without lying to everything else in them.

**ExVersion: kernel32's version functions, answered by the module that asks.** The augmented
kernel32 forwards GetVersion, GetVersionExA, GetVersionExW, VerifyVersionInfoA and
VerifyVersionInfoW to ExVersion.dll and keeps Windows 2000's own at the ordinal-only aliases
1132..1136 (`KERNEL32_REDIRECTS`, appended after ExNls's). The module asking is the image the
call returns to (VirtualQuery of the return address: a MEM_IMAGE region's allocation base); its
product version comes from the VS_FIXEDFILEINFO of its version resource, read where it is mapped
by ExCompat's own parser (`exc_imageversion.c`, now shared), each range first confirmed readable
(IsBadReadPtr: a section without the read attribute is mapped PAGE_NOACCESS). Three answers:
1. a program that was given another version (ExCompat's AppCompat entry for it, ExSpoof's launch)
   -- recognised by its PEB's major/minor differing from the running system's
   (KUSER_SHARED_DATA.NtMajorVersion/NtMinorVersion) -- keeps it in every module, answered with
   Windows XP's rules;
2. otherwise, a module of the product the **module entry** names sees the entry's version with
   Windows XP's rules: `HKLM\SOFTWARE\ExWrapper\AppCompat`, value `*` (no file can be named so),
   `5.1.2600.3 product=14`, written by `ExCompatCfg /preset office2010` (which the installer runs)
   and removed by `/unpreset`; ExCompatCfg refuses `*` without `/product`, and ExVersion ignores
   an entry naming no product -- it would change every module of every program. The program and
   its other modules keep Windows 2000's answers;
3. everything else: Windows 2000's own function, unchanged.
The entry is read once per process with ntdll's registry routines; the registry's answer --
entry, absence, or an invalid entry -- is kept (a changed entry applies to programs started
afterwards, as ExCompat's), while a read that fails otherwise (a thread impersonating a client
that may not read the key) is not, and is retried at the next call. advapi32, msvcrt, rpcrt4,
ole32 and most of Windows import these functions, so ExVersion is in winlogon, lsass, services
and nearly every program: it imports kernel32 alone and none of the five functions (an import
would come back to itself), resolves its routines once, keeps no per-module cache (a module can
be unloaded and another loaded at its address), allocates nothing and uses under 2 KB of stack.

**Windows XP's rules, reverse engineered.** Windows XP SP3's own code (kernel32 and ntdll
5.1.2600.5512) against Windows 2000 SP4 + Rollup 1's (5.0.2195.7006):
* `RtlVerifyVersionInfo` (XP 0x7C934AC7, its blocks spread over 0x7C92CF4B..0x7C94D89B; W2K
  0x77FAB820): a zero type mask is STATUS_INVALID_PARAMETER; RtlGetVersion fills a zeroed
  OSVERSIONINFOEXW; the suite: for each of the 16 bits the request sets, the condition must be
  VER_AND (the bit present, else STATUS_REVISION_MISMATCH) or VER_OR (a present bit noted), any
  other STATUS_INVALID_PARAMETER, then VER_OR with no bit present is a mismatch; then major,
  minor, service-pack major and minor, most significant first: the condition starts VER_EQUAL,
  the major reads its own, each later part reads its own only while the one in hand is still
  VER_EQUAL (otherwise the major's is handed down); a failed comparison of unequal parts is a
  mismatch, a passed one of unequal parts settles the version (the rest skipped), equal parts go
  on; a failed service-pack-minor comparison is a mismatch whatever; then build, platform and
  product type each on its own. The comparison helper (XP 0x7C92E27A = W2K 0x77FAB75F) compares
  signed 32-bit values, and for the minor version and the service-pack minor number compares the
  sprintf("%d") texts instead (strcmp: a minor version reads as the digits after a point, 2 above
  10). Windows XP differs from Windows 2000 in two places: **it looks at the suite only when the
  type mask has VER_SUITENAME** (Windows 2000 whenever the request's suite mask is not 0 -- an
  uninitialised suite member makes its answer FALSE with ERROR_BAD_ARGUMENTS), and for a condition
  mask without VerSetConditionMask's mark (bit 63) it reads **0 -- never passing -- for the
  service-pack minor number and the platform id** (Windows 2000 the mask's low byte; both read the
  same fixed places for the other fields, the compiler's folding of an old `mask >> (1 << bit)`).
  VerSetConditionMask is the same code in both.
* `RtlGetVersion` (XP 0x7C91964B): as Windows 2000's, plus the service-pack text from the PEB
  (bounded, an empty text when there is none: Windows 2000's GetVersionExW copies one only when
  there is one, leaving the caller's buffer otherwise) and one rule: on a workstation
  (RtlGetNtProductType == VER_NT_WORKSTATION) VER_SUITE_TERMINAL is cleared from the suite mask.
* kernel32's `GetVersionExW/A`, `VerifyVersionInfoW/A` and `GetVersion` are the same code in both
  (the size checks -- ERROR_INSUFFICIENT_BUFFER --, the reserved byte from a kernel32 global, the
  ANSI text through RtlUnicodeStringToAnsiString, STATUS_INVALID_PARAMETER -> ERROR_BAD_ARGUMENTS
  and STATUS_REVISION_MISMATCH -> ERROR_OLD_WIN_VERSION, anything else TRUE; GetVersion's
  packing, 0x0A280105 for XP SP3).
`modules/exversion/exversion_verify.c` is RtlVerifyVersionInfo, kernel32's mapping, the
workstation rule and the packing, as pure computation; ExVersion answers 1 and 2 with it over
Windows 2000's GetVersionExW (the numbers from the PEB) or RtlGetVersion, the module entry's
numbers and "Service Pack N" put in where it applies.

**ExCompat corrected.** ExCompat's in-memory redirect of kernel32!VerifyVersionInfoW was
introduced as "Windows 2000's VerifyVersionInfoW compares against the machine-wide version, not
the PEB". It does not: Windows 2000's RtlGetVersion reads the PEB fields ExCompat writes. What
differs is the rules, and the redirect's own comparison was an approximation (the suite and the
independent fields in another order, no decimal text, no unmarked masks). It now answers with the
shared `exversion_verify.c`, and steps aside where kernel32 forwards VerifyVersionInfoW to
ExVersion (GetProcAddress then returns code outside kernel32), which answers a program given
another version itself. ExCompat's `EXC_VERSION` and its entry parser moved into
`exc_imageversion.c` (`ExcEntryVersion`), so both modules read an entry the same way.

Validated:
* host: `test/host/exversion_hosttest.py` -- part 1: Windows XP's ntdll in the emulator over a PEB
  and shared user data the suite lays out, against `exversion_verify.c` built natively (ASan +
  UBSan): 22,462 requests (each type bit with each condition, marked and unmarked masks, the
  hierarchy, the decimal texts, the suite, random), every status identical; GetVersion's packing
  on 2,000 machines; Windows 2000's RtlGetVersion plus the workstation rule equal to Windows XP's
  on 500. Part 2: the shipped ExVersion.dll beside Windows 2000's and Windows XP's kernel32 and
  ntdll in one emulator -- a product-14 module on Windows 2000 and every module of a program
  given XP SP3 get exactly Windows XP SP3's answers (the return value, the last error, the whole
  structure; every size, good and bad), product-11 modules, modules without a version resource
  and code outside any image exactly Windows 2000's; the entry absent, without a product,
  malformed, not a string or too long: Windows 2000's; unreadable: Windows 2000's, read again,
  then applied and kept; no DllMain yet; no aliases (ERROR_PROC_NOT_FOUND, never a call back into
  itself). Both parts: 43,399 checks, 0 failures; 10 of 10 mutants of `exversion_verify.c`
  caught. `test/host/imageversion_hosttest.py` adds the entry's version parser.
* target: `test/versiontest.c` (VERSIONT.EXE with VERPRB14.DLL / VERPRB11.DLL) -- on Windows XP
  SP3 20 of 20 (every module Windows XP's answers, the request table's verdicts confirmed).
  On Windows 2000 + ExWrapper (upgrade acceptance runs #35 and #36, GOFFAES3 step 5b): 25 of 25 --
  kernel32's five functions lead to ExVersion.dll with Windows 2000's own at #1132..#1136, the
  module entry `* = 5.1.2600.3 product=14` in place, the test program and its product-11 module
  given Windows 2000's own answers byte for byte (5.0.2195 "Service Pack 4"), the product-14
  module Windows XP SP3's from its DllMain on (0x0A280105, 5.1.2600 platform 2 "Service Pack 3",
  13 requests with XP's verdicts and last errors), MSO.DLL and GROOVEEX.DLL loaded by a program
  that is not Office, `MAPILogon` returning 0 with MSO.DLL loaded; and with the program given
  Windows XP SP3 (`ExCompatCfg /set VERSIONT.EXE xpsp3`) 54 of 54 -- every module of it Windows
  XP SP3's answers. Windows starts with the augmented kernel32 (`GAES3-SYSAUG-COUNT 21`), and
  every other result is as in run #34 (run #35's one failure, OFFDOC's Access size check, was the
  test's own race -- HANDOFF/STATUS.md; run #36: OFFDOC 24 of 24).

**The Direct3D runtime (2026-12-14).** One exception to answer 1: in a program given another
version, a module whose export directory names it `d3d9.dll` or `d3d8.dll` -- Windows XP's
Direct3D runtime, which picks its kernel paths by the version it is told -- is answered the
running system's own version (`exversion_system.c`: the shared user data's major and minor,
ntdll.dll's build, the kernel's CSDVersion DWORD), with Windows XP's rules. Without it, `d3d9.dll`
in PowerPoint (given Windows XP SP3 by ExCompat) would take Windows XP's kernel paths on Windows
2000's kernel. See "Direct3D 9 on Windows 2000" below; `test/versiontest.c` gained the probe
VERPRBD3.DLL for it.

### The test machine that did not power off (2026-12-09)

**Symptom.** Some acceptance runs ended with "guest did not power off" -- runs #39 and #40 among
them, not every run -- and the harness then stopped qemu by force after three minutes. The results
were already in, but a forced stop is exactly what a test of an installer must not need, and an
intermittent hang hides whatever else might be holding a shut-down.

**What held it.** `harness/guest_session.sh` keeps the screen of a guest that does not power off
(`poweroff-blocked-HHMMSS.png`). Run #40's: PowerPoint's window ("Presentation1") behind Office's
error report, "Microsoft PowerPoint has encountered a problem and needs to close", with "Recover my
work and restart Microsoft PowerPoint" checked. While that report is open, Windows' shut-down does
not proceed. The start-up test's own log (OSMOKE) gives the chain: PowerPoint crashes at start
without DirectX 9.0c (the user's prerequisite: GFX.DLL's delay-loaded `d3d9!Direct3DCreate9`);
Office's crash reporter DW20.EXE shows its report (dialog 133 of `DWINTL20.DLL`: "Don't Send"
1001, "Send Error Report" 1005 -- labelled "Send Report Later" when offline -- and the check box
1071, BS_AUTOCHECKBOX, checked by default); the test answered every foreign dialog with IDOK and
then WM_CLOSE, which with that box checked restarts the crashed program. So PowerPoint started
again, crashed again and reported again: in run #40, eight more reports, from eight more DW20.EXE
processes, during the tests of Outlook and Access. Whether one of them was open when the harness
pressed the power button was a matter of timing -- hence "intermittent".

**Not ExWrapper's, but the test's.** `test/officesmoke.c` now clears a foreign dialog's checked
check boxes before it answers the dialog, the way a user who clears the box does: BM_SETCHECK to
unchecked, then the WM_COMMAND(BN_CLICKED) notification a click sends the dialog, both through
SendMessageTimeout (SMTO_ABORTIFHUNG, 5 s) so a hung dialog cannot stop the test; each cleared box
is named in the log. Hard-error message boxes, the other foreign dialogs the test answers, have no
check boxes. Upgrade acceptance run #41: one report, "cleared check box '&Recover my work and
restart Microsoft PowerPoint'", PowerPoint gone (exit status 1), no report during the seven
applications tested after it, and the guest powered itself off three seconds after the power
button. PowerPoint itself starts once DirectX 9.0c is installed (checked on Windows XP SP3, whose
own DirectX 9.0c is enough) -- and, since 2026-12-14, on Windows 2000 with ExWrapper, which
installs that same runtime (see "Direct3D 9 on Windows 2000" below).

### Every XP-era program, not only Office: what the system DLLs export by name (2026-12-09)

**The question.** ExWrapper's modules implement more of Windows XP than the augmented system DLLs
used to export: the forwarders had been added for what Office 2010, its setup and Mypal import. A
program reaches a function only through the system DLL it imports it from, so everything else was
unreachable -- e.g. every MinGW-w64 C program that prints, whose stdio takes stdin/stdout/stderr
from `msvcrt!__iob_func`, stopped on Windows 2000 with "The procedure entry point __iob_func could
not be located". A sweep compared, for the 22 augmented DLLs, Windows XP SP3's exports with
Windows 2000's (SP4 + Rollup 1 + Internet Explorer 6 SP1) plus the recipe: 252 missing XP names
had an implementation in a module. They were not all exposed: each was compared with Windows XP
SP3's own code (Ghidra on XP's binaries, with the Windows XP SP3 and Windows 2000 SP4 symbol files
the user supplied -- lab only, never committed), and only faithful ones go out; the older
"contract-level" versions found on the way are being ported first.

**shell32 and shlwapi: Windows 2000's own functions under XP's names.** Windows XP exports by name
many functions Windows 2000 has too but exports by ordinal only. 111 shell32 names are given now,
each to an ordinal that is provably the same function on both systems: XP SP3 exports it by that
name at that ordinal; Windows 2000 exports the ordinal unnamed; Windows 2000 SP4's own symbols
(shell32.pdb, mapped through the .dbg file's OMAP table because the binary is BBT-optimized) name
the function at that ordinal -- or its alias, as XP aliases it (ILCreateFromPath = ILCreateFromPathW,
IsLFNDrive = IsLFNDriveW); SHFlushClipboard is OleFlushClipboard, SHLoadOLE folded with another
"return S_OK"; ShellMessageBoxW and SHAllocShared..SHFreeShared (520..523) jump into shlwapi as XP's
forward there -- and both functions pop the same number of argument bytes. The test keeps out
ordinals 104/105, Windows XP's Activate_RunDLL / AppCompat_RunDLLW, which are FileMenu_DeleteAllItems
/ FileMenu_DrawItem on Windows 2000. Among the 111: IsUserAnAdmin, the ILxxx ID-list functions,
SHAlloc/SHFree, SHChangeNotifyRegister/Deregister, Shell_GetImageLists, PickIconDlg, RestartDialog,
SHCreateDirectory, ShellMessageBoxA/W, SHGetSetSettings, Read/WriteCabinetState. shlwapi gets 11:
the shared memory (7..10), GetAcceptLanguagesA/W (14/15), IsCharSpaceW (29) and StrCmpCA/CW/ICA/ICW
(155..158) -- the same ordinals and argument bytes in XP's, Windows 2000's and Internet Explorer 6
SP1's shlwapi. Those names used to be forwarded to ExShlwap, whose SHAllocShared/SHLockShared kept
no block header: Windows' blocks start with one, so a block Explorer made was read from the wrong
place and one made by a program through the name was not Windows' format. The genuine functions
carry the names now (ExShlwap keeps its versions exported only for the restart that completes an
upgrade, when an earlier augmented shlwapi still forwards to them).

**msvcrt: the C runtime functions XP's msvcrt 7.0 added**, as programs built against msvcrt.dll
(MinGW, MinGW-w64) import them -- 18 of them, in ExMsvcrt:
* `__iob_func`, `__pctype_func`, `___mb_cur_max_func`, `___lc_codepage_func`, `___lc_handle_func`,
  `___setlc_active_func`, `___unguarded_readlc_active_add_func`: return Windows 2000's msvcrt's own
  data exports (`_iob`, `_pctype`, `__mb_cur_max`, ...), as XP's do (disassembled earlier);
* `_strtoi64` / `_strtoui64`: Windows XP's `_strtoxq` (msvcrt 0x77C1C610), ported: white space by the
  locale's isspace, one sign, the bases (below 0, 1 or above 36: 0 and *end = the string, errno
  untouched), "0x" for base 0 and 16, digits by isdigit/isalpha/toupper (the byte passed to toupper
  as a signed char, as XP does), no digit -> 0 and *end = the string, overflow -> ERANGE and
  _UI64_MAX / _I64_MIN / _I64_MAX, a minus sign negating (for the unsigned form too). The version
  before skipped only four white-space characters and never set ERANGE;
* the `_aligned_*` family: XP's code (0x77C29DAF..0x77C29FC6) on the C runtime's heap -- malloc,
  _expand, _msize, free, memmove -- with XP's block layout (the malloc'd block in the DWORD below
  the data, rounded down to 4), alignment 0 taken as 4, EINVAL for an alignment that is not a power
  of two or an offset not below a non-zero size, XP's realloc order (offset check before the
  alignment check, _expand in place when the data cannot move down, the data moved to its new
  place). The version before used the process heap, its own header and no errno;
* `_vscprintf`, `_vscwprintf`, `_scprintf`, `_scwprintf`: XP's run msvcrt's printf engine into an
  unbounded string stream that writes nothing; Windows 2000's engine has no such stream, so the text
  is formatted by Windows 2000's own `_vsnprintf` / `_vsnwprintf` into a buffer that doubles until it
  fits (those return the count when it fits and -1 only when it does not). The count is therefore
  exactly what this machine's vsprintf writes -- a buffer sized by it always holds the result. The
  version before counted with ExWrapper's own printf engine, which could differ from msvcrt's (a
  buffer sized by it could be too small for msvcrt's sprintf).
ExMsvcrt now imports these from msvcrt.dll itself (already loaded: it is reached through msvcrt's
forwarders). Then, the same way: `_wcstoi64`/`_wcstoui64` (forwarded before: Office's licensing
service imports them) are Windows XP's `_wcstoxq` (0x77C1CB03) -- white space by the locale's
iswctype, and XP's `_wchartodigit` (0x77C1DF66): the decimal digits of every script it knows
(Arabic-Indic, Extended Arabic-Indic, Devanagari, Bengali, Gurmukhi, Gujarati, Oriya, Telugu,
Kannada, Malayalam, Thai, Lao, Tibetan, Myanmar, Khmer, Mongolian, fullwidth), any script's zero
taken as the leading 0 of base 0; the version before read ASCII digits only and never set ERANGE.
`_wtof` is XP's (0x77C1CD9B): the locale's white space, wcstombs, Windows 2000's atof (before:
wcstod). `_wcserror` / `__wcserror` follow XP (0x77C3647B / 0x77C35390) -- the C runtime's message
table through mbstowcs, the prefix and ": " only for a prefix that is not empty (before: also for
an empty one), XP's 68-character buffer, a static fallback for `_wcserror` -- and are exported now,
as is `_resetstkoflw` (0x77C2C03F, the Windows NT path: the page below the stack pointer's becomes
the guard page again unless it is within two pages of the stack's base). Not exposed:
`_snscanf`/`_snwscanf` and the wide console
functions still run on ExWrapper's own engines rather than msvcrt's, `_set_SSE2_enable`,
`__crtCompareStringW` & co., `__uncaught_exception` and the C++ exception helpers wait for the
same treatment.

**kernel32: GetSystemTimes, GetProcessHandleCount, CheckRemoteDebuggerPresent**, ported from XP SP3
(0x7C861EA6, 0x7C86210A, 0x7C85AA22): GetSystemTimes sums one 0x30-byte record per processor from a
buffer of the call's own (the version before shared a static buffer between threads) and treats an
answer of another length as STATUS_INTERNAL_ERROR; GetProcessHandleCount writes through the result
pointer without testing it, as XP; CheckRemoteDebuggerPresent refuses a NULL process handle or result
pointer with ERROR_INVALID_PARAMETER before asking the kernel. Since ported and exported the same
way: the DEP policy functions (`exkernel_dep.c`) and the fiber conversion (`exkernel_fiber.c`:
ConvertFiberToThread, with ConvertThreadToFiber and DeleteFiber repointed so the TEB byte
HasFiberData is kept as XP keeps it). The other implemented kernel32 names
(DebugBreakProcess, SetUserGeoID, CheckNameLegalDOS8Dot3, NUMA,
firmware variables, LZ) are approximations of XP and stay unexported until each is ported: e.g.
XP's CheckNameLegalDOS8Dot3W is ntdll's RtlIsNameLegalDOS8Dot3, XP's SetUserGeoID validates the id
against the GEO table, XP's DebugBreakProcess is ntdll's DbgUiIssueRemoteBreakin.
`FindActCtxSectionStringW/A` stay unexported on purpose (see the notes in the augmentation tool:
the Visual C++ 2005/2008 runtimes would refuse to start from system32).

**The recipe.** tools/extend_pe_exports.py appended new forwarders after the highest ordinal in use;
in kernel32 that is the pinned aliases' 1100..1136, so a new forwarder landed at 1137 and the recipe
recorded it as pinned there (an ordinal the installer would require free on every machine). New
forwarders now continue the run appended right after the original export table (kernel32: 880..882,
"any").

**Validated.** `test/xpnamestest.c` (XPNAMES) checks every name at its ordinal's address and the
functions at work -- a shared block allocated through one DLL's name and locked, read, unlocked and
freed through the other's in both directions, an ID list, the shell allocator, StrCmpC*/IsCharSpaceW,
IsUserAnAdmin against CheckTokenMembership; `test/xpexportstest.c` (XPEXP) imports every new msvcrt
and kernel32 name -- it does not start where one is missing -- and checks the accessors against
msvcrt's data, 22 _strtoi64/_strtoui64 cases (value, end, errno), the aligned allocator (alignment,
data kept, XP's layout, EINVAL), the four counts against sprintf/swprintf (short and long) and the
three kernel32 functions. Both give their verdicts on Windows XP SP3 first (the reference): see
HANDOFF/STATUS.md for the runs. Results: Windows XP SP3 XPNAMES 159/159, XPEXP 66/66 (second round
included); Windows 2000 upgrade acceptance runs #40 (XPNAMES 185/185, XPEXP 46/46) and #41 (XPNAMES
185/185, XPEXP 66/66), every other on-target test unchanged, and both uninstall checks "the machine
is as Windows had it".

### What XP-era programs import: an audit of real programs, and the third round (2026-12-09)

**The method.** "Every XP SP3-era program" cannot be checked one program at a time, but what a
program needs from Windows is written in its import table. `tools/xp_program_import_audit.py`
reads the import tables (static and delay-loaded) of a folder of programs and lists every function
Windows 2000 SP4 + Rollup 1 + IE 6 SP1 + ExWrapper does not export -- the machine's own system32,
the XP files and WinSxS assemblies the installer adds, ExWrapper's new DLLs and the augmented
system DLLs as the recipe makes them -- with how many images import it. Nothing is run; the files
are parsed. The first corpus (lab only, never committed): XP-supporting releases downloaded from
the projects' own GitHub release pages -- Git for Windows 2.10.0 (the last for XP, 32-bit portable:
MinGW-w64 programs and the MSYS2 runtime), Media Player Classic - Home Cinema 1.7.13, CMake 3.13.4,
Notepad++ 7.5.9 and 7.9.2, WinMerge 2.16.10, PeaZip 6.5.1, Rufus 2.18, ninja 1.8.2, ConEmu, Process
Hacker 2.39 -- and Python 2.7 extension wheels from PyPI built with Visual C++ 2008 (pywin32 228,
psutil, wxPython, pygame, Pillow, lxml, pyzmq): 980 x86 images.

**Two blind spots of the audit, fixed (2026-12-23).** Until then the tool (1) took msvcrt.dll for a
redistributable Visual C++ runtime -- its name starts like MSVCR80.DLL's -- and never checked what
programs import from it, although msvcrt.dll is Windows' own C runtime, which the recipe augments; and
(2) did not count the Windows Installer 4.5 the installer swaps into system32, so a program calling
Windows Installer 3.x functions looked short of them. Now every runtime Windows 2000 ships in system32
(msvcrt.dll, atl.dll, mfc42.dll, msvcp50.dll, ...) is audited as a system DLL unless the program
brings its own copy, and `dist/ExWrapperSetup/msi45` is step 4 of the provided set. What it shows that
was hidden: Windows Vista's InkBall (6.0.6001) imports four of Windows Vista's msvcrt additions
(`__CxxFrameHandler3`, `_except_handler4_common`, `_ftol2`, `_ftol2_sse` -- not Windows XP's; now
ExMsvcrt's, B11 and E6 -- InkBall itself then asks for Vista's game licensing, which is not
provided);
Adobe's Creative Suite 4 setup (Setup.exe) delay-loads MsiSourceListSetInfoW and
MsiSourceListAddMediaDiskW by ordinal (268, 274), Windows Installer 3.0 functions that Windows 2000's
own msi.dll (2.0) lacks and the installed 4.5 exports.

**What it found.** Many functions those releases import are Windows **Vista** functions --
condition variables, SRW locks, InitializeCriticalSectionEx, GetTickCount64,
QueryFullProcessImageNameW, if_nametoindex, ConvertLengthToIpv4Mask, PdhAddEnglishCounterW -- in
programs whose later releases quietly stopped running on XP (Pillow 6.2.2's _imaging.pyd, ConEmu
2023, Notepad++ 7.9.2's libcurl, psutil 5.6.7, Process Hacker 2.39): those do not run on Windows XP
SP3 either and are outside ExWrapper's goal (Windows XP SP3's surface). The Windows XP functions
missing were few and specific:
* ntdll `bsearch` -- 15 of Git for Windows' MinGW-w64 programs (git.exe, git-daemon.exe,
  git-credential-store.exe, ...) import it from ntdll, not from msvcrt;
* ntdll `RtlGetNtVersionNumbers` -- Git's MSYS2 runtime msys-2.0.dll (bash, ssh, the Unix tools);
* user32 `DisableProcessWindowsGhosting` -- MPC-HC's crash reporter CrashRpt.dll;
* iphlpapi's ICMP echo functions -- Process Hacker's network tools (delay-loaded); XP programs
  that ping import them from iphlpapi because Windows XP moved them there from icmp.dll;
* uxtheme ordinal 61 (`OpenThemeDataEx`, ordinal-only in XP) -- MPC-HC.EXE imports it by number --
  and `IsThemeDialogTextureEnabled` -- pywin32's _winxptheme.pyd: ExUxTheme's export table was not
  XP's (the fourth round, below, makes ExUxTheme XP's uxtheme in the classic style, from XP's code);
* user32's Raw Input (`RegisterRawInputDevices`, `GetRawInputData`, `GetRawInputDeviceList`,
  `GetRawInputDeviceInfoW`) -- MPC-HC.EXE imports them statically (see B3);
* advapi32 `CredGetTargetInfoW`, `CredReadDomainCredentialsW`, `CredWriteDomainCredentialsW` --
  pywin32's win32cred.pyd (the lsass side of the Credential Manager, B4);
* kernel32 `DebugSetProcessKillOnExit` -- Git's ldd.exe (the XP debug-object model, A2).

**The third round** exposes the first four, each Windows XP SP3's own code (or proved the same):
* `bsearch` (ExNtdll) is XP's ntdll bsearch (0x7C9151D3), which is the Microsoft C runtime's: the
  element probed first is the middle one for an odd count but the one before the middle for an even
  count, and the half kept is counted the same way -- so among equal keys XP returns a particular
  one, and the comparison function sees a particular sequence of elements. The version before was a
  textbook binary search that also refused a NULL key (XP passes it to the comparison function).
  `test/host/exntdll_xpexports_hosttest.py` runs XP's ntdll and the shipped ExNtdll in one emulator:
  12,829 searches (lengths 0..48 with many equal keys, every key around their values, element widths
  1/4/12, an empty array at address 0, NULL keys) with the element returned and every comparison
  made identical; the version before fails 11,136 of them.
* `RtlGetNtVersionNumbers` (ExNtdll): XP's returns constants of its own build (5, 1, 0xF0000A28)
  that nothing a program does can change -- Cygwin and MSYS2 use it to read the real version. On
  Windows 2000 the equivalent is the running system's: major and minor from KUSER_SHARED_DATA (the
  kernel's, the same in every process), the build from the version resource of the ntdll.dll the
  process runs (2195), with 0xF for a free build or 0xC when that resource carries VS_FF_DEBUG. The
  version before read the PEB, where ExCompat and ExSpoof write the version a program is GIVEN --
  so a program given Windows XP would have read XP's numbers there.
* `DisableProcessWindowsGhosting` (ExUser): XP's (user32 0x7E456421) is NtUserCallNoParam(2), which
  sets a flag the window manager reads when a window stops responding; Windows 2000's window manager
  does not ghost windows at all (its user32 knows no "Ghost" class), so there is nothing to opt out
  of: returning, with the thread's last error untouched, is the whole function.
* The ICMP echo functions (ExWsock, `exwsock_icmp.c`): XP SP3's iphlpapi code for IcmpCreateFile,
  IcmpCloseHandle, IcmpSendEcho, IcmpSendEcho2, IcmpParseReplies (and the internal parser
  IcmpSendEcho2 uses, which does not turn IP_NEGOTIATING_IPSEC into IP_DEST_HOST_UNREACHABLE),
  Icmp6CreateFile, Icmp6SendEcho2, Icmp6ParseReplies, register_icmp, do_echo_req and do_echo_rep
  (with XP's status table). They open \Device\Ip (\Device\Ip6) and send IOCTL_ICMP_ECHO_REQUEST
  exactly as Windows 2000's own icmp.dll does -- whose code is the same but for two places, XP's
  here: a synchronous request the driver completes later is judged by its I/O status, not by the
  wait's result; and CreateEventA's failure is tested against NULL. Windows 2000 has no IPv6 stack,
  so Icmp6CreateFile fails as on an XP without IPv6 (ERROR_FILE_NOT_FOUND). An asynchronous
  IcmpSendEcho2 keeps its I/O status block in the last 8 aligned bytes of the reply buffer, as XP.
  `test/host/exwsock_icmp_hosttest.py` runs XP's iphlpapi and the shipped ExWsock against a TCP/IP
  driver played by Python -- every NtCreateFile argument, the request block byte for byte, the
  lengths, event, APC and status-block place, the return value, the last error and the reply buffer
  afterwards, for synchronous and asynchronous echoes with every driver outcome, data and option
  sizes, reply buffers from too small to large, odd alignments, the parsers and the do_echo queue:
  20,314 checks, all equal.

The on-target tests take the same functions on the real systems: XPEXP (`test/xpexportstest.c`)
imports `bsearch` and `RtlGetNtVersionNumbers` from ntdll and `DisableProcessWindowsGhosting` from
user32 -- probe order and results for an even and an odd array with equal keys, the system's
version against KUSER_SHARED_DATA and ntdll.dll's file version (through version.dll), the same
answer with another version written into the PEB; IPHLP (`test/iphlpapitest.c`) pings 127.0.0.1
through every ICMP function, synchronously, with an event and with an APC routine, and checks the
parsers, a too-small buffer, Icmp6CreateFile without IPv6 and the do_echo round trip. Windows XP
SP3 (the reference): XPEXP 93/93, IPHLP 22/22. Windows 2000 + ExWrapper (upgrade acceptance run
#42): XPEXP 93/93 and IPHLP 22/22 with the same answers, every earlier on-target test unchanged,
Office's documents 24/24, and the uninstall check after it found the machine as Windows had it.

### Windows XP's uxtheme in the classic style: ExUxTheme, the fourth round (2026-12-09)

**Why.** The audit above found MPC-HC.EXE importing uxtheme's ordinal 61 (`OpenThemeDataEx`, which
Windows XP exports by number only) and pywin32's _winxptheme.pyd importing
`IsThemeDialogTextureEnabled`; neither program starts without them. ExUxTheme was written earlier
for Office 2010's setup and answered "no visual style" by its documentation: 50 exports by name
(two of XP's missing, four Windows Vista/7 functions XP does not have), no ordinals, and answers
that were what the documentation describes rather than what XP's code does -- which error comes for
which wrong argument, what SetWindowTheme leaves on the window, what DrawThemeParentBackground sends
to the parent.

**What Windows XP does with no visual style** -- reverse engineered from XP SP3's uxtheme.dll
(6.0.2900.5512, base 0x5AD70000; Ghidra with XP's symbol file, lab only). With the Windows Classic
style (or its Themes service stopped) uxtheme's list of render objects is empty, its hook state is
"no hooks" (g_eThemeHookState = 2), and IsThemeActive asks the Themes service over \ThemeApiPort,
which answers nothing. Theme handles exist only for a loaded visual style, so every function that
takes one first makes its own argument checks -- in its own order: E_INVALIDARG, E_POINTER, a NULL
device context's E_HANDLE, an empty rectangle's S_FALSE -- and then finds no render object for the
handle: E_HANDLE (0x80070006), NULL included. Windows 2000 has no Themes service and no visual-style
engine: this is its permanent state. ExWrapper keeps it so: **Windows 2000's classic look stays the
default** -- not imitated, but the look XP's own engine leaves alone when no style is active -- and
nothing in ExWrapper loads a visual style.

**ExUxTheme now** (`modules/exuxtheme/exuxtheme.c`) is XP's code on that path, step for step:
* XP's export table: the 48 named exports at XP's ordinals (with XP's aliases: GetThemeColor =
  GetThemeEnumValue = GetThemeInt, GetThemeFilename = GetThemeString -- one function each in XP),
  OpenThemeDataEx at #61 and the Classic* system functions at #43-#46, by number only as in XP.
  XP's other ordinal-only exports serve its theme control panel and Themes service (OpenThemeFile,
  ApplyTheme, SetSystemVisualStyle, ...): they load and apply visual styles, which this DLL never
  does, so they are not exported. The four Vista/7 functions are gone: XP has none of them, and a
  program finding them would take the system for a newer Windows.
* IsThemeActive / IsAppThemed FALSE with the last error 0; OpenThemeData / OpenThemeDataEx NULL with
  HRESULT_FROM_WIN32(ERROR_NOT_FOUND) as the last error, after removing the window's theme property
  as XP does; CloseThemeData and every handle function with XP's checks before E_HANDLE.
* What needs no visual style works as on XP: Get/SetThemeAppProperties (3 by default); SetWindowTheme
  and EnableThemeDialogTexture keep their state in window properties at XP's fixed atoms (0xA910 the
  sub-id list, 0xA911 the sub-application name, 0xA912 the theme handle, 0xA916 the parent-background
  handshake, 0xA917 the dialog texture flags; "$" marks an empty name) and SetWindowTheme sends
  WM_THEMECHANGED(-1, 3) as XP; GetWindowTheme, IsThemeDialogTextureEnabled; DrawThemeParentBackground
  asks the parent to paint the child's background with WM_ERASEBKGND and WM_PRINTCLIENT through the
  child's origin and clip region (XP's CSaveClipRegion: the DC's clip region saved and restored, a
  rectangle intersected); the system values through a NULL theme (GetThemeSysColor / ColorBrush /
  Size / Bool / Int / Font / String: the classic values, the font from SPI_GETICONTITLELOGFONT or
  the 500-byte NONCLIENTMETRICS); the Classic* ordinals (user32's functions, after clearing the last
  error as XP's ENTER_CLASSICSYSMETCALL does through IsAppThemed); GetCurrentThemeName
  HRESULT_FROM_WIN32(ERROR_NOT_FOUND).
* EnableTheming: XP's UpdateThemeRegistry and InitUserTheme on the user's own hive
  (RegOpenCurrentUser, HKCU\Software\Microsoft\Windows\CurrentVersion\ThemeManager: ThemeActive,
  LoadedBefore, the policy values of HKCU\...\Policies\System and Terminal Services' per-session
  rule) -- the user's choice is recorded as XP records it, and with no Themes service no style loads.
* GetThemeDocumentationProperty on a visual-style file named by path: the file is loaded as a data
  library, its PACKTHEM_VERSION resource must be 3 (else HRESULT_FROM_WIN32(ERROR_BAD_FORMAT)), the
  string table answers the eight standard names (DisplayName, ToolTip, Company, Author, Copyright,
  URL, Version, Description: strings 5000-5007), and any other name -- or a standard one the table
  lacks -- is looked up in the [documentation] section of the file's THEMES_INI text by XP's parser -- its scanner with XP's line capacity
  (518 characters; XP's buffer runs into the next field beyond that), sections it skips (ColorScheme,
  Size, File, Subst) and the parse error 0x80070648 for any other, an empty value's
  HRESULT_FROM_WIN32(ERROR_NOT_FOUND).

**Three answers differ from XP's**, each for a Windows 2000 reason, and the code says why at each:
DrawThemeIcon first makes sure the Common Controls 6.0 it would draw with can be loaded (XP's
EnsureUxCtrlLoaded, through ExUxTheme's own manifest, resource 1, which names Common Controls 6.0):
Windows XP always has it, Windows 2000 has 5.81, so the answer is E_FAIL where XP's is E_HANDLE (no
icon is drawn either way; with a Common Controls 6.0 assembly in WinSxS it is XP's). GetThemeSysBool
for flat menus asks user32 for SPI_GETFLATMENU, which Windows 2000's user32 refuses with
ERROR_INVALID_PARAMETER; its menus are the non-flat ones, so the answer is XP's with the setting off,
FALSE with the last error 0. EnableTheming under the visual-style policy would also schedule XP's
visual-style installer (themeui.dll /InstallVS) at the next logon: Windows 2000 has no themeui.dll
and ExWrapper installs no visual style, so nothing is scheduled.

**Office 2010 and the four Vista/7 names.** setup.exe, osetup.dll and MSO.DLL resolve the same 50
uxtheme names -- DrawThemeTextEx and the three panning-feedback functions among them -- into a table
with GetProcAddress, once, and call through it without a NULL test. On Windows XP the four are NULL,
so Office guards them: osetup.dll calls DrawThemeTextEx only when IsThemeActive and IsAppThemed are
both TRUE and the panning functions only on Windows 7 or later (its cached version, major.minor at
least 6.1); setup.exe calls only IsThemeActive, CloseThemeData, IsAppThemed and GetCurrentThemeName.
On Windows 2000 with ExUxTheme neither guard opens, exactly as on Windows XP.

**Testing.** `test/host/exuxtheme_hosttest.py` loads XP's uxtheme.dll and the shipped ExUxTheme (a
relocated copy) in one emulator and asks both every question, with Windows played by Python --
windows, window properties and atoms, device contexts and clip regions, the user's registry, theme
files (valid ones, wrong packer versions, documentation sections with long lines, odd sections and
empty values), Windows 2000's SystemParametersInfo, activation contexts with Common Controls 5.81 or
6.0 -- and compares the return value, the last error and everything written: 26,370 checks, all equal
(the three differences above checked as such). On the target, `test/uxthemetest.c` (UXTHEMET.EXE,
with UXTTHEME.MSS, a theme file built from `test/uxthemetest_theme.rc`) takes the same functions on
the real systems: XP's export table and ordinals, the classic state, OpenThemeData / #61, the window
properties and WM_THEMECHANGED, DrawThemeParentBackground's messages, the handle functions' argument
checks, the system values against user32's, EnableTheming's ThemeActive choice (put back afterwards)
and GetThemeDocumentationProperty: 69 checks. Windows XP SP3 with its Themes service stopped (the
reference): 69/69. Windows 2000 + ExWrapper (upgrade acceptance run #43): 69/69 -- DrawThemeIcon
E_FAIL and flat menus FALSE with the last error 0 as explained above, EnableTheming leaving
ThemeActive at 0 because no visual style is named -- with every earlier on-target test unchanged,
the start-up test 9 of 10 as before (PowerPoint: DirectX 9.0c) and Office's documents 24/24.

### Steam on Windows 2000 -- the last Windows XP Steam client, step 1: ConnectEx / DisconnectEx, the TCP/UDP owner tables, GetGeoInfoA, StopTraceA (2026-12-14)

**Why.** The last Steam client that supports Windows XP (December 2018) runs on Windows XP SP3 (checked on
the XP reference machine: one Steam.exe process, 104 DLLs, its own window). On Windows 2000 +
ExWrapper it ended at once with exit code 1 and only a line on standard error:
`\src\common\net.cpp (263) : Fatal Assertion Failed: PlatformSocketsInit failed, error [no name
available] (10022)`. Steam.exe's PlatformSocketsInit asks the TCP/IP provider for ConnectEx and
DisconnectEx (WSAIoctl, SIO_GET_EXTENSION_FUNCTION_POINTER); Windows 2000's msafd.dll knows only
AcceptEx, GetAcceptExSockaddrs and TransmitFile and answers anything else WSAEINVAL. Behind that come
the DLLs Steam loads, whose static imports Windows 2000 does not export (an import audit of all 56 x86
images of the client): steamclient.dll imports iphlpapi's GetExtendedTcpTable, ICU's icuuc.dll
kernel32's GetGeoInfoA, steamservice.dll advapi32's StopTraceA, and SDL2.dll -- statically imported by
SteamUI.dll, friendsui.dll, serverbrowser.dll, panorama.dll and the overlay -- user32's raw input
functions.

**ConnectEx / DisconnectEx / SO_UPDATE_CONNECT_CONTEXT (ExWsock, `exwsock_extensions.c`).** Windows XP
added them to mswsock.dll, the TCP/IP provider, over two new afd.sys requests (SUPER_CONNECT,
SUPER_DISCONNECT). Windows 2000's afd.sys numbers those functions for WinSock Direct (SAN) instead, so
they must never be sent there. The provider-level design, like XP's: the augmented msafd.dll redirects
WSPStartup to `ExWsock.WSPStartup` (the original kept reachable at ordinal 1100), which calls msafd's
and replaces two entries of the provider's procedure table:
* WSPIoctl answers SIO_GET_EXTENSION_FUNCTION_POINTER for WSAID_CONNECTEX / WSAID_DISCONNECTEX itself
  (an overlapped lookup completes through msafd with its own GUID, so the OVERLAPPED, event and
  completion port behave as XP's), everything else goes to msafd;
* ConnectEx without data is Windows 2000's own IOCTL_AFD_CONNECT on the socket with the caller's
  OVERLAPPED -- the request XP's connect uses too; with data, the connect is private and a thread-pool
  continuation sends the data with the caller's OVERLAPPED (AFD_SEND) or completes it with the
  failure (AFD's no-operation request, which completes an IRP with a given status); XP's checks in
  XP's order (no OVERLAPPED: ERROR_INVALID_PARAMETER; short or unreadable name, unreadable data:
  WSAEFAULT; datagram or raw socket, unbound socket: WSAEINVAL; connected: WSAEISCONN); XP's
  NtStatusToSocketError table for failures;
* DisconnectEx is the provider's TransmitFile without a file, with TF_DISCONNECT (and TF_REUSE_SOCKET
  when asked): Windows 2000's afd.sys disconnects that way, synchronously or with the OVERLAPPED;
  flags other than TF_REUSE_SOCKET or a non-zero reserved argument WSAEINVAL, as XP;
* WSPSetSockOpt answers SO_UPDATE_CONNECT_CONTEXT: not connected (SO_CONNECT_TIME 0xFFFFFFFF)
  WSAENOTCONN; else Windows 2000's SO_UPDATE_ACCEPT_CONTEXT naming the socket itself (msafd's
  SockCoreAccept: connected state, helper context, window sizes, the handle context), then the
  connection options re-applied to the new connection (TCP_NODELAY, SO_KEEPALIVE, TCP_EXPEDITED_1122,
  IP_TOS) as XP's WSH_NOTIFY_CONNECT does.
Known differences: after SO_UPDATE_CONNECT_CONTEXT getpeername still shows msafd's cached (empty)
peer address (Windows 2000's afd.sys has no remote-address query); SIO_KEEPALIVE_VALS and SO_RCVBUF
are not re-applied; with data, the send is issued from a pool thread (CancelIo from the caller's
thread does not cancel it); TransmitPackets and WSARecvMsg are not provided yet.
Verified: `test/connectextest.c` gives the same 33 verdicts on Windows XP SP3 (mswsock's own) and on
Windows 2000 + ExWrapper (acceptance runs #49 and #50): lookups, events and completion ports, data
after the connection, refusals (WSAECONNREFUSED / ERROR_CONNECTION_REFUSED), the immediate refusals,
I/O without the context update, shutdown before and after it, DisconnectEx in every form. Host test
`exwsock_extensions_hosttest.py`: 153 checks against the provider played in Python, and the status
mapping compared with XP SP3's own routine run in the emulator (mutants caught).

**The TCP/UDP owner tables (ExWsock, `exwsock_tcptables.c`, `exwsock_tcpstack.c`,
`exwsock_tcpowner.c`).** Windows XP's iphlpapi functions, step for step (XP SP3's iphlpapi
5.1.2600.5512): GetExtendedTcpTable / GetExtendedUdpTable in every class, AllocateAndGet{Tcp,Udp}Ex-
TableFromStack (XP RTM) and the Ex2 forms with GetTcpExTable2FromStack / GetUdpExTable2FromStack (XP
SP2), GetOwnerModuleFrom{Tcp,Udp}[6]Entry, Get{Tcp,Udp,Ip,Icmp}StatisticsEx and
Get*StatsFromStackEx -- the same checks in the same order, the same size estimates for a call without a
buffer (the stack's count plus ten rows), the same errors, msvcrt's qsort with XP's comparison
routines (including XP's sort of the owner-module tables from 4 bytes before their first record).
Where XP's iphlpapi reads its tcpip.sys, these read Windows XP's query ids (0x102 .. 0x110) answered
over Windows 2000's stack, whose tcpip.sys has only id 0x101 (the plain rows; 5.0.2195.7049 checked:
anything else is STATUS_INVALID_PARAMETER). The owning process: Windows 2000's tcpip.sys records it
(TdiConnect / TdiListen / TdiOpenConnection store PsGetCurrentProcessId) but has no query for it.
What Windows 2000 shows instead: afd.sys creates each socket's address object with a kernel handle and
then a user-mode handle to the same file object in the binding process (msafd keeps it as the socket's
TDI address handle). So the owner scan reads the system handle list, keeps the file objects held both
by the kernel (Windows 2000 lists its kernel handle table under process id 0 -- found on the target)
and by a user-mode process, reads their name (\Device\Tcp, \Device\Udp) and their address
(TDI_QUERY_ADDRESS_INFO) and so maps address and port to the process. No I/O is ever issued on any
other handle (a query on an arbitrary handle can block for good on Windows 2000). SeDebugPrivilege is
enabled only in a thread token for the scan. Listeners and UDP endpoints no user-mode process holds
are kernel-mode clients' (NetBT, the SMB server): the System process, as XP reports them; TIME_WAIT
connections have no owner (0), as on XP.
Known differences: the owner-module rows' creation time and call stack are zero (Windows 2000's stack
records neither; XP's own code then names svchost.exe for a svchost socket, not the service DLL); a
closed socket's lingering connection (FIN_WAIT, LAST_ACK) reports 0, XP still the process that closed
it; IPv6 answers as an XP without an IPv6 stack (ERROR_NOT_SUPPORTED); an inherited socket handle is
reported for the oldest holder.
Verified: `test/tcptabletest.c` on Windows XP SP3 and on Windows 2000 + ExWrapper -- the same 34
verdicts: every class, the owner of this program's listener and connections, of a child process's
client connection (Steam's case: which process is at the other end of a local connection), listener
and UDP socket, the SMB listeners' System owner, TIME_WAIT's 0, sorting, refusals, the owner modules
(the program's name and path), the AllocateAndGet forms, the statistics functions.

**GetGeoInfoA (ExKernel, `exkernel_geo.c`)** is XP SP3's: GetGeoInfoW into an 80-character buffer,
then WideCharToMultiByte with the ANSI code page. ICU (icuuc.dll) reads the user's region code with
it. GetGeoInfoW itself still answers from ExKernel's table of nations (ISO codes and UN numbers): the
latitude, longitude, RFC 1766, LCID and the localized names, which Windows XP reads from geo.nls and
kernel32's string resources, are a separate step (see the backlog below). (2026-12-21: done, apart from
the localized names -- GetGeoInfoW is XP's code over XP's geo.nls table, E1.)

**StopTraceA and the other ControlTrace shorthands (ExAdvapi, `exadvapi_etw.c`)** existed in ExAdvapi;
the augmented advapi32 now exports QueryTrace, StopTrace, UpdateTrace and FlushTrace (A and W).
Windows 2000's ControlTrace knows query, stop and update; FlushTrace reaches it with
EVENT_TRACE_CONTROL_FLUSH, which its kernel logger does not have (ERROR_INVALID_PARAMETER).

**LTRACE (`test/launchtrace.c`)**, a diagnostic tool, not part of the package: a small user-mode debugger
that records how a program starts, process by process -- DLL loads with paths, the loader breakpoint,
exceptions with module + export names (access violations, delay-load failures, C++ exceptions,
thread names), debug output, exit codes -- so a program's start can be compared between Windows XP
and Windows 2000.

**Next:** step 2 (raw input, GetLayeredWindowAttributes), then Steam's start on Windows 2000 under
LTRACE.

### Steam on Windows 2000, step 2: Windows XP's raw input and GetLayeredWindowAttributes (ExUser) (2026-12-14)

**Why.** SDL2.dll (SDL 2.0.9), which SteamUI.dll, friendsui.dll, serverbrowser.dll, panorama.dll,
the overlay and the streaming client import statically, imports GetRawInputData,
GetRawInputDeviceList, RegisterRawInputDevices and GetRawInputDeviceInfoA from user32 -- SDL's relative
mouse mode (RegisterRawInputDevices for the mouse, WM_INPUT with RAWMOUSE deltas while the cursor is
clipped to a 2x2 rectangle) and its XInput check (the device list, "IG_" in the device names). Chromium
Embedded delay-loads GetLayeredWindowAttributes, DefRawInputProc and GetRawInputDeviceInfoW. Windows XP
implements raw input in win32k.sys; Windows 2000's win32k has none of it.

**What Windows XP does (reverse engineered, win32k.sys and user32.dll 5.1.2600.5512 with their public
symbols).** The device list: win32k registers for Plug and Play notifications on the mouse, keyboard
and HID interface classes, in that order, each including the interfaces that already exist, and puts
every device it is told about at the head of its list -- HID collections in reverse key order, then
keyboards, then mice; generic desktop pointer, mouse, keyboard and system-control collections are no
HID devices to raw input (xxxHidCreateDeviceInfo). Device information comes from the class drivers'
own requests (IOCTL_MOUSE_QUERY_ATTRIBUTES, IOCTL_KEYBOARD_QUERY_ATTRIBUTES with the type and subtype
from the keyboard's WMI block MSKeyboard_ExtendedID when there is one, IOCTL_HID_GET_COLLECTION_
INFORMATION and the preparsed data). Registration: a per-process table of inclusions, page-only
requests and exclusions plus a word of keyboard/mouse flags (HidRequestValidityCheck,
SetProcDeviceRequest, InsertProcRequest, DerefIncludeRequest, SetLegacyDeviceFlags,
AdjustLegacyDeviceFlags, _GetRegisteredRawInputDevices with its Shell sort). Delivery: the raw input
thread turns each MOUSE_INPUT_DATA / KEYBOARD_INPUT_DATA / HID report into a HIDDATA object and posts
WM_INPUT into the input queue of the foreground process's target window (no target: the queue's focus
window, else its active window), RIM_INPUTSINK to sinks that are not in the foreground
(PostRawMouseInput, PostRawKeyboardInput, ProcessHidInput); a key that fires a hot key gives no raw
input (xxxDoHotKeyStuff runs first) unless the foreground process has RIDEV_NOHOTKEYS, which turns the
hot keys off instead; button records are posted before the low-level hooks run, movement records after
them. RIDEV_NOLEGACY drops the legacy messages: every key's (Alt and Tab still reach the Alt+Tab
handling, but no message is posted for them), every mouse movement's, the buttons' of the receiving
process, the wheel's; RIDEV_CAPTUREMOUSE also keeps a click from activating another window. An
HRAWINPUT lives until the thread removes its next message (xxxRealInternalGetMessage frees the previous
WM_INPUT's object); GetRawInputBuffer copies the waiting records of the thread's queue at 4-byte-aligned
offsets, frees them and deletes their messages -- and reports ERROR_INSUFFICIENT_BUFFER, -1, whenever the
last record it looked at is not smaller than the whole buffer, even after copying records (a buffer of
exactly one record's size always fails, after taking the record: checked on XP).

**On Windows 2000 (ExUser, `modules/exuser/exuser_raw*.c`).** The same machinery in user mode, in every
process that registers: the devices from the same Plug and Play manager list
(CM_Get_Device_Interface_ListW returns each interface's symbolic link as the kernel stores it, so the
names are Windows XP's, "\??\..." with the instance path's own letter case), asked the same requests
with handles opened without access rights; the registrations with every rule above; and an input thread
that holds Windows 2000's low-level keyboard and mouse hooks while the process wants the devices and
reads registered HID collections itself (ReadFileEx), turning each event back into Windows XP's record
and delivering it by Windows XP's rules with PostMessageW. A WH_GETMESSAGE hook on each receiving thread
keeps the books exactly where xxxRealInternalGetMessage does: it frees the previous WM_INPUT's record
when the thread removes its next message, turns the WM_INPUT of a record GetRawInputBuffer already took
into WM_NULL, and turns the legacy messages RIDEV_NOLEGACY suppresses into WM_NULL (keys matched by
message, key, scan code and time; buttons and movements by message and time: an input message carries
the time of its event). Rebuilding the records: the keyboard hook has every field of RAWKEYBOARD (the
virtual key reported as XP reports it, VK_SHIFT for both Shift keys; the E0 flag is the hardware
prefix, which Right Shift and Num Lock never have although the layouts mark them extended; the Pause
key's E1 1D 45 gives XP's two records). A real mouse's records come from its class driver (below: "The
mice's own records"). What has none -- injected input, and a machine still waiting for its restart -- is
rebuilt from the hook: a movement reaches it as the point the cursor is
about to take before the clip rectangle and the screen edges apply: that point less the cursor's
position before the event is the movement in pixels, and Windows 2000's acceleration (thresholds,
acceleration level, speed) is undone to recover the mouse's counts -- exact with the cursor clipped to
2x2 (SDL's relative mode). Hot keys: whether a key fires one is what RegisterHotKey answers (a
combination someone holds is refused); with RIDEV_NOHOTKEYS the hook holds such a key back from win32k
(the Windows key, which opens the Start menu, included). GetLayeredWindowAttributes (`exuser_layered.c`):
Windows 2000's win32k keeps a layered window's attributes but cannot be asked for them, so the augmented
user32 redirects SetLayeredWindowAttributes to ExUser, which calls Windows 2000's routine (kept at the
ordinal-only alias 1100) and records what it accepts as two window properties; the getter answers with
XP's checks and errors (not layered: ERROR_INVALID_PARAMETER; never set: FALSE without an error of its
own).

**What only win32k could do exactly.** A low-level hook is told that a key was pressed, not on which
keyboard: keys are attributed to the first keyboard of the list (exact with one keyboard; the mice are
told apart). An injected movement to an absolute position (SendInput, MOUSEEVENTF_ABSOLUTE) is reported
as the movement it causes; one SendInput with a movement and a button gives two records (XP one). An
event that another program's low-level hook keeps, when that hook was installed after this program
registered, does not reach ExUser: a mouse's record follows with the next event, an injected one is
lost. GetRawInputDeviceInfo keeps answering for a device that has left until the next device list. WM_INPUT
is a posted message: it is retrieved before the input messages that follow it, GetMessageTime is the
posting time and GetMessageExtraInfo 0 for it (Windows XP's queue status QS_RAWINPUT: below).
RIDEV_NOLEGACY's suppressed messages are retrieved and emptied rather than never generated, so the
thread's synchronous key state still follows the keys, and other processes' windows under the cursor
still get mouse movements. With RIDEV_NOHOTKEYS but without RIDEV_NOLEGACY, a key held back from a hot
key reaches the application as raw input only; a click RIDEV_CAPTUREMOUSE holds back does not update
the asynchronous button state. Whether a key fires a hot key is asked of win32k with RegisterHotKey,
and win32k (FindHotKey) counts a combination as held only when a window owns it or the asking thread
does: a window-less hot key that another thread registered is not seen (window-owned hot keys --
Explorer's, applications', the Windows key's own -- are). A layered window made layered again reports its earlier attributes until
they are set again.

**Verified.** `test/rawinputtest.c` (RAWINPT.EXE) on Windows XP SP3 and on Windows 2000 + ExWrapper
(the installed user32.dll forwarding to ExUser): the same 25 verdicts and the same values -- the device
list in XP's order with XP's names, the device
information (the PS/2 mouse's sample rate is what each system's i8042prt reports: 100 on XP, 60 on
Windows 2000), RegisterRawInputDevices' verdict on 27 flag combinations (Windows Vista's flags refused),
the registered list, the keyboard (make code, break flag, virtual key, message, extra information, no
device for injected input) and mouse records through SendInput (3/-2 and 25/0 relative, the wheel's
120, 30/20 and -40/5 with the cursor clipped to 2x2), GetRawInputData's sizes and errors, a handle's
life, GetRawInputBuffer (3 records, then XP's refusal of a one-record buffer), RIDEV_NOLEGACY (raw input
without legacy messages, Tab included; legacy messages again without the flag), hot keys (Ctrl+Alt+F23
registered for the test window: the hot key fires and the press gives no raw input; with
RIDEV_NOHOTKEYS the hot key does not fire and the press gives raw input), DefRawInputProc,
GetLayeredWindowAttributes. Acceptance run #51 (upgrade, the package with ExUser's raw input and the
augmented user32): no regression -- AESPROV 20, FILECOPY 15, CRYPT32 26, FAULTREP 8, NLSINV 6,
OLEAUTI8, IPHLP 22, CONNECTEX 33, TCPTABLE 34, CREDUI 21, STGOPT 25, XPNAMES 185, XPEXP 93, UXTHEME
69, D3D9 20, DEVMODE 27, ADSSD 32, MDUMP 29, VERSION 29 and 73, the 10 Office applications, OFFDOC
38/38, the 24 system DLLs augmented; RAWINPUT 21 of 23 there, the two RIDEV_NOLEGACY checks having run
while another window held the foreground (the test now takes it back before the checks that need it,
and names the window that had it).

**The queue status QS_RAWINPUT (2026-12-27, `exuser_rawqueue.c`).** Windows XP's winuser.h made the bit 0x0400 part of
QS_INPUT, and so of QS_ALLINPUT and PM_QS_INPUT: every program built for Windows XP that asks for "all input" or "input
only" passes it, raw input or not. Windows 2000's GetQueueStatus refuses it (user32 allows 0x41FF; XP 0x45FF) and answers 0
-- a game loop that looks at the queue this way never sees a message --, NtUserPeekMessage refuses it in PeekMessage's upper
word (win32k allows 0x00FF; XP 0x04FF), and MsgWaitForMultipleObjects(Ex) takes it but never wakes for it. The augmented
user32 repoints GetQueueStatus, PeekMessageW/A and MsgWaitForMultipleObjects(Ex) at ExUser, which passes every call without
the bit straight on and answers the bit from its own records: GetQueueStatus reports raw input as new once and as waiting
until it is taken; PeekMessage, asked for any kind of input, takes a waiting WM_INPUT first and then the other input (Windows
XP turns any bit of QS_INPUT into all of them, xxxRealInternalGetMessage @ 0xBF8020F4: also a program that asks for the mouse
alone gets keys and raw input); the waits wake for posted messages in a process that registered for raw input. RAWINPUT's five
new checks (queue-*) give the same verdicts and values on Windows XP SP3 and on Windows 2000: 30 of 30 on both.

**The mice's own records (2026-12-27; ExNtos.sys, `exntos_pointer.c`; ExUser, `exuser_rawpointer.c`; the protocol:
`include/expointer.h`).** Windows XP's win32k makes a RAWMOUSE of the MOUSE_INPUT_DATA it reads from the mouse class driver.
Windows 2000's win32k reads the same records and tells user mode only where the cursor goes: whole pixels, after the pointer
speed. With the speed turned down the counts are gone -- at speed 4 four movements of one count each came out as 0, 0, 0, 4 --,
a tablet's or a virtual machine's absolute position looked like a movement, a packet with a movement and a button gave two
records, and with two mice nobody could tell which one it was. So the kernel takes part: when the first program registers for
the raw mouse, ExUser asks \Device\ExNtos (IOCTL_EXPOINTER_START), and ExNtos.sys puts a filter device on top of every
mouse's stack (IoGetDeviceInterfaces, IoAttachDeviceToDeviceStack), where win32k's reads enter. The filter changes and delays
nothing; it copies the records of the reads that pass back up into a ring of 512, with the mouse's number and the time, while
somebody listens. A machine without such a program keeps Windows 2000's mouse stacks as they are.
  * *Opening a HID mouse.* The class driver hands every open on to hidclass.sys, which refuses one that does not share
    (STATUS_SHARING_VIOLATION), and IoGetDeviceObjectPointer opens without sharing: the PS/2 mouse was watched, the USB tablet
    was not. The filter opens the mouse itself, shared for reading and writing.
  * *Mice without a device interface.* win32k (OpenMultiplePortDevice) also opens \Device\PointerClassLegacy0 to 9, the mice
    of drivers from before Plug and Play, and with ConnectMultiplePorts in Mouclass\Parameters nothing but
    \Device\PointerClass0, where the class driver brings all mice together. The filter opens what win32k opens; the raw input
    device list shows these devices under these names, mice and keyboards, in Windows XP's order. Compared with Windows XP
    SP3 with a lab port driver of the old kind: the same list, names and attributes, the same 38 records of 38 packets.
  * *A session over the network* (Windows 2000 Server) has a mouse of its own, which win32k reads from the connection:
    there the driver is not asked, and the records are rebuilt from the hook.
  * *The read that was already there.* win32k's pending read did not pass the filter: one packet of each mouse, once after a
    start of Windows, is not seen. The driver says which mice that is true of and when the packet has come; ExUser rebuilds it
    from the hook.
  * *Which records belong to an event.* win32k (5.0.2195, ProcessMouseInput, xxxMoveEventAbsolute, QueueMouseEvent) takes a
    packet up, notes the time from the shared user data, calls the low-level hooks for the movement and only then reads that
    mouse again; the buttons follow from the raw input thread with the packet's time. The driver's records carry the same
    clock's time, so the records up to an event's time are due at it. An event no record explains is not a mouse's: the
    keypad moving the pointer (MouseKeys) gives no raw input, as on Windows XP.
  * *A hook that keeps the event.* Windows XP posts the raw record all the same, from its mouse queue
    (ProcessQueuedMouseEvents); earlier ExUser left a kept movement out.
  * *Why not the keyboard.* Its records would let a program read what is typed on the logon desktop; Windows XP's raw input
    does not. The low-level hook has every field of RAWKEYBOARD.
  * *Stability.* Each request holds the filter's remove lock; IRP_MN_REMOVE_DEVICE is passed on first, then the filter waits,
    detaches and goes. The driver stays loaded once a filter is on. `test/rawpointertest.c` (RAWPTR.EXE) asks wrong questions,
    from any position, from 64 listeners and from 8 threads at once; it found a request for records older than the first one
    answered from ring memory never written (now counted, not computed). Under Driver Verifier on exntos.sys, mouclass.sys,
    mouhid.sys, hidclass.sys and i8042prt.sys (special pool, IRQL, pool tracking, I/O verification, then with 12 allocations
    refused on purpose) while a USB mouse was plugged in, moved and pulled out more than 200 times: no finding, no failure.
  * *Compared with Windows XP SP3:* 88 packets of a real mouse (single counts, fast movements, both axes, buttons, the wheel,
    far past the screen's edge), a USB tablet beside it: the same 90 records at pointer speeds 1, 4, 10, 14 and 20, value for
    value (`RAWINPT listen SPEED`). A USB mouse pulled out and put back three times while a program listened: 210 of 210
    movements. With the previous ExNtos.sys (an upgrade before the restart) everything works as before. The same after
    hibernation with the filters on, and on two processors (RAWPTR's stress for two minutes, a mouse pulled out 45 times).
    Upgrade acceptance #120: RAWINPUT 33 of 33, RAWPTR 8 of 8, all 84 test programs without a failure, uninstall clean.

**A program's own low-level keyboard hook (2026-12-27, `exuser_keyhook.c`).** The new check input-own-key-hook gave another
answer on Windows XP than on Windows 2000: when the first WH_KEYBOARD_LL hook of the chain belongs to the process in the
foreground and this process has the raw keyboard registered, Windows XP calls none of the chain (xxxKeyEvent, 0xBF847EBB). A
game that keeps every key in its hook and plays by raw input depends on it. The augmented user32 repoints
SetWindowsHookExW/A, UnhookWindowsHookEx and UnhookWindowsHook at ExUser (originals at aliases 1151-1154), which installs a
program's low-level keyboard hook with a procedure of its own that passes the keys on, or past the program's procedure while
the exception holds; every other hook goes straight to Windows 2000's functions. There is no such rule for the mouse. RAWINPUT
is 33 checks now, 33 of 33 with the same values on Windows XP SP3 and on Windows 2000.

**The input thread's priority (2026-12-14).** Windows 2000's raw input thread calls a low-level hook
and waits only so long for its answer (LowLevelHooksTimeout); when the hooking thread has not run by
then, the event goes on without it: no raw record, and nothing held back. Windows XP produces raw input
in win32k's raw input thread, which runs at a real-time priority; ExUser's input thread, which does that
work for its process, now runs at the highest priority a thread of an ordinary process can have
(THREAD_PRIORITY_TIME_CRITICAL), so no busy thread below real time keeps it from answering. It waits
between events, so it takes no time from the process's other threads. Load from programs of normal
priority did not skip the hook at the earlier priority either -- under two CPU-bound threads the test
passed five runs of five (Windows boosts the thread a hook call wakes) -- and passes the same load three
runs of three at this one. (The change was made for acceptance run #53's RIDEV_NOLEGACY failure, first
put down to the host's load at that moment; the failure was something else -- the next paragraph.)

**RIDEV_NOLEGACY in the acceptance runs: Windows 2000's "Getting Started" screen (2026-12-14).** Run #54
failed the same check as run #53 (raw-mouse=2 where 3 are expected, moves=2 where none are), and both
runs' own records name the cause: "foreground-taken phase=mouse class=_BerksWin2kWelcomeApp_" and
"window-under-cursor class=_BerksWin2kWelcomeApp_". Windows 2000's "Getting Started" screen
(welcome.exe), which appears at every logon, had come up over the topmost test window and taken the
foreground; the sample's click landed on its "Register Now" and opened the Registration Wizard -- the
"#32770" window that held the foreground in the next phase, and the wizard on the runs' later
screenshots. The movement's raw record and the click's release went nowhere because the test process was
no longer in the foreground, as on Windows XP, and the mouse messages went to the window under the
cursor, as on Windows XP: the input went where Windows sends it, not where the test expected. (Run #51's
two RIDEV_NOLEGACY failures, put down to "another window held the foreground", were the same.) The
test now puts its window back at the top of the topmost band before each phase, keeps the cursor in its
client area, and takes a RIDEV_NOLEGACY sample again -- up to three times, naming the windows -- when
the test window was not both the foreground window and the window under the cursor before or after it,
or another program's window was activated meanwhile (WM_ACTIVATEAPP): judged from the windows alone,
never from the input counted.

### Steam on Windows 2000, step 3: Windows XP's GetAdaptersAddresses (ExWsock) (2026-12-14)

**Why.** With steps 1 and 2 in place Steam.exe starts on Windows 2000 and loads steamclient.dll, but
under LTRACE (`test/launchtrace.c`) it then wrote "\src\common\net_misc.cpp (213) : Assertion
Failed: CalcUnIPThisBox - GetAdaptersAddresses returned 232" twice and went no further: no window, none
of the logs Steam writes next (content_log, shader_log, compat_log, configstore_log), which Windows XP's
Steam writes within seconds. ExWsock's GetAdaptersAddresses was a translation of GetAdaptersInfo: on a
machine without a network card -- the test machines have none Windows 2000 or XP has a driver for --
GetAdaptersInfo has nothing to report, and the translation answered ERROR_NO_DATA (232). Windows XP's
GetAdaptersAddresses never does that for AF_UNSPEC or AF_INET: it always lists the loopback interface.
The translation differed elsewhere too -- its packing, the friendly name (the description instead of the
Network Connections name), no DNS suffix, DNS servers, multicast groups or prefixes, Windows XP's flags
and lifetimes missing, *SizePointer rewritten on success.

**What Windows XP does (reverse engineered, iphlpapi.dll 5.1.2600.5512 with its public symbols).**
GetAdaptersAddresses checks its pointers (SizePointer readable and writable, Reserved NULL, a buffer
writable for one 144-byte record; else ERROR_INVALID_PARAMETER) and builds a list, then packs it.
For AF_UNSPEC and AF_INET (GetAdapterAddresses, ForEachIPv4Interface) it walks the adapter list that
GetAdaptersInfo also reports and then a static record, IPv4LoopbackInterfaceInfo -- "MS TCP Loopback
interface", index 1, type 24 -- and for each (AddIPv4InterfaceInfo): the description widened with the
system code page; the MTU and the operational state from the interface's MIB_IFROW
(GetIfEntryFromStack; MIB_IF_OPER_STATUS 0-1 down, 2-3 dormant, 4-5 up); the zone indices (the
interface for the first four scopes, 1 for ten more, 0 for the last two); the friendly name, unless
GAA_FLAG_SKIP_FRIENDLY_NAME, from netman's HrLanConnectionNameFromGuidOrPath (the "Name" under
...\Control\Network\{4D36E972-...}\<adapter GUID>\Connection), else
NhGetInterfaceNameFromDeviceGuid (the TCP/IP stack's interface list maps the device to its interface
GUID, the name mappers name it), else the adapter name -- the loopback interface's name is not a GUID,
so it is "MS TCP Loopback interface" (FindOrCreateIpAdapter, NewIpAdapter); the DNS data from the
adapter's key under ...\Services\Tcpip\Parameters\Interfaces (GetAdapterDnsInfo): the suffix is
"Domain", else "DhcpDomain", dynamic DNS is on unless "RegistrationEnabled" is 0, the adapter suffix is
registered when "RegisterAdapterName" is set, and the servers (GetAdapterDnsServers, after a WSAStartup
it never undoes) are "NameServer", else "DhcpNameServer", split at spaces, commas and semicolons --
an empty field ends the list -- and parsed as numeric addresses; then, for every row of the IPv4
address table with the adapter's index (AddIPv4UnicastAddressInfo): an address 0.x.x.x marks the
adapter receive-only, any other becomes a unicast record -- origin manual, or DHCP for an adapter with
DHCP (169.254.x.x: well-known prefix, random suffix), DAD state preferred, the three lifetimes the DHCP
lease's end minus time() for every address (static ones included: 0 minus now), DNS-eligible unless
link-local or random (Windows XP compares the network-order address with 0x7F000001, so 127.0.0.1
itself counts as eligible), transient and "primary" from the row's wType -- and its multicast groups
(GetIgmpList), each group once per adapter; with GAA_FLAG_INCLUDE_PREFIX each configured address's
on-link prefix (address AND mask, the mask's length). FixPrimaryOrder then moves the primary addresses
to the front of each list (the last one found first), leaving their mark (flag 0x04) in the result.
For AF_UNSPEC and AF_INET6 the IPv6 interfaces follow -- through the IPv6 stack's device; without it
(Windows XP until "netsh interface ipv6 install") nothing is added. No record at all: ERROR_NO_DATA;
an unknown family gets that too. The size (GetSizeofAdapterAddresses) and the packing
(GetAdapterAddressesEx): each record, then its friendly name, description and DNS suffix (UTF-16) and
its ANSI name, rounded up to 4 bytes, then its unicast (48 bytes), anycast, multicast and DNS server
records (24 bytes; prefixes only with GAA_FLAG_INCLUDE_PREFIX), each followed by its socket address
rounded up to 4 bytes, the next adapter right after. A missing or smaller buffer: ERROR_BUFFER_OVERFLOW
with that size; a big enough one is cleared in full, filled, and *SizePointer left as the caller set
it.

**On Windows 2000 (ExWsock, `modules/exwsock/exwsock_adapters.c`).** The same algorithm, step for
step, over Windows 2000's own services, which are the ones Windows XP reads: iphlpapi's
GetAdaptersInfo, GetIpAddrTable, GetIfEntryFromStack and GetIgmpList, netman's
HrLanConnectionNameFromGuidOrPath (Windows 2000's netman has the same routine, reading the same key),
ntdll's RtlGUIDFromString, the same registry keys; the result is packed exactly as Windows XP packs it.
`NhGetInterfaceNameFromDeviceGuid`, which Windows 2000's iphlpapi lacks, is Windows XP's lookup over
Windows 2000's NhpAllocateAndGetInterfaceInfoFromStack and NhGetInterfaceNameFromGuid, and the
augmented iphlpapi.dll now forwards it to ExWsock as well. What Windows 2000 cannot supply stays absent
rather than made up: there is no IPv6 stack, so nothing follows the IPv4 interfaces and an IPv6 literal
among the DNS servers is skipped (there is no stack to use it with); a stack
that cannot list an address's groups leaves its multicast list empty (Windows XP's GetIgmpList never
refuses one; failing the whole call over it would serve no one). Everything else -- the MTUs, the
descriptions, the groups -- is what Windows 2000's own stack reports: Windows 2000's loopback interface
has an MTU of 1500 where Windows XP's has 1520, its RTL8139 driver describes itself as "NDIS 5.0
driver", and it joins no SSDP group, having no SSDP service.

**LTRACE.** It now loads user32 before it starts the program, as every launcher has (Explorer, cmd.exe,
any GUI program): user32's start-up loads the AppInit_DLLs, and ExCompat there opens Windows XP's
launch gate in the process -- without it Windows 2000's kernel32 refused Steam.exe (subsystem version
5.1) with ERROR_BAD_EXE_FORMAT. When the time limit ends a run with processes still running, it writes
every thread's stack report to its log (registers, frame chain, return addresses on the stack) --
what a program that hangs or idles is waiting for.

**Verified.** `test/adaptersaddrtest.c` (ADAPTADR.EXE) derives, from the machine's own data, what
Windows XP's GetAdaptersAddresses returns there and compares: the errors, the size contract, the
packing record by record, every adapter (index, name, description, hardware address, type, MTU,
state, flags, zone indices), its unicast addresses (order, origins, DAD state, flags, lifetimes), its
multicast groups, DNS suffix and servers and friendly name, the loopback record, the GAA_FLAG_*
switches and AF_INET. Windows XP SP3 passes it, 19 of 19 without a network card and 24 of 24 with an
RTL8139 card on QEMU's user network (DHCP address, DNS server and domain); Windows 2000 with the new
ExWsock passes it the same, 19 of 19 and 24 of 24, with the same values apart from each machine's own
data -- the old ExWsock failed it (ERROR_NO_DATA). The harness can now give a guest such a card
(QEMU_EXTRA_ARGS, `harness/guest_session.sh`).

Acceptance run #52 (upgrade over the Office image) passed every suite with the new ExWsock --
ADAPTADDR 19 of 19 on the test machine, which has no network card Windows 2000 has a driver for,
IPHLP 22, CONNECTEX 33, TCPTABLE 34, and the Office, XP-function and system DLL suites as before --
apart from two RAWINPUT checks (RIDEV_NOLEGACY on and off) that a defect of the test failed: the test
moved the mouse to fixed screen points, and on that machine Windows 2000's "Getting Started" window
lay over them, so the legacy mouse messages went to that window. The test window is now topmost and
the points are taken from its client area (ClientToScreen); Windows XP passes the corrected test 25 of
25.

**Steam.** On the image of run #52, Steam (under LTRACE, 4 minutes) now goes on as on Windows XP: no
assertion, 170 DLLs loaded and no unhandled exception; it loads netman.dll as XP's Steam does, its
start-up threads finish (CApplicationManagerPopulateThread, CAppInfoCacheReadFromDiskThread,
CHTTPRequestCache), DirectSound, WMI, WinHTTP and the name-space providers load, the main thread waits
in its message loop (GetMessageW, from vgui2 for steamui) -- and Steam's window opens, "CREATE NEW
ACCOUNT / LOGIN TO AN EXISTING ACCOUNT", the same window Windows XP's Steam shows on the XP reference
machine. One difference remains visible in the trace: hid.dll is loaded and unloaded every three
seconds (SDL's device polling); on Windows XP another module (XInput) keeps it loaded. It has no effect
on Steam.

### Steam on Windows 2000, step 4: Windows XP's getaddrinfo / getnameinfo (ExWsock) and IP text routines (ExNtdll) (2026-12-14)

**Why.** Steam's client finds its servers by name with getaddrinfo, as every program written for
Windows XP resolves names; Windows 2000's ws2_32 has none of the six functions (getaddrinfo,
GetAddrInfoW, freeaddrinfo, FreeAddrInfoW, getnameinfo, GetNameInfoW), and the augmented ws2_32.dll
forwards them to ExWsock. ExWsock's resolver was its own, not Windows XP's. An on-target test of XP's
behaviour (`test/addrinfotest.c`, below) found it passing 4 checks of 22: it answered without Winsock
started; it made none of XP's argument checks; a numeric host's result lacked AI_NUMERICHOST in
ai_flags; it forced a socket type where XP leaves 0, and failed services with a code of its own (11)
instead of XP's WSATYPE_NOT_FOUND; it refused " 80" and "-1", which XP's strtoul reads; it gave a
numeric host no canonical name, read an IPv4 literal for AF_INET6, knew no "ipv6-literal.net" names; its
getnameinfo answered the port number instead of the services database's name, and had none of XP's
errors.

**What Windows XP does (reverse engineered, ws2_32.dll 5.1.2600.5512 with its public symbols).**
GetAddrInfoW: Winsock not started -- WSANOTINITIALISED, returned without touching *ppResult or the last
error; no node and no service -- WSAHOST_NOT_FOUND; hints with ai_addrlen, ai_canonname, ai_addr or
ai_next set -- WSANO_RECOVERY; AI_CANONNAME without a node -- WSAEINVAL; a family other than 0, AF_INET
and AF_INET6 -- WSAEAFNOSUPPORT; a socket type above SOCK_RAW -- WSAESOCKTNOSUPPORT (other flag bits are
not looked at). The service (ServiceNameLookup): a number when strtoul reads the whole text (" 80" and
"-1" included: htons of the value), else the services database for TCP unless datagrams were asked for
and for UDP unless streams were; a name only one protocol knows sets the socket type to it; unknown --
WSATYPE_NOT_FOUND, or WSANO_RECOVERY when the database itself failed. The node: an IPv6 literal
(WSAStringToAddressW for AF_INET6, then for link- and site-local addresses the "-s.ipv6-literal.net"
form, Dns_Ip6LiteralNameToAddressW), else an IPv4 literal (RtlIpv4StringToAddressW, non-strict, the
whole text, and -- unless AI_NUMERICHOST -- at least three dots, so "127.1" is a name), else, unless
AI_NUMERICHOST (WSAHOST_NOT_FOUND then), a lookup through the name space providers (QueryDns,
QueryDnsForFamily: WSALookupServiceBeginW / NextW with SVCID_INET_HOSTADDRBYNAME and, for IPv6, the AAAA
class, NS_DNS, a 0x83C-byte buffer grown once), following aliases up to 8 times, the addresses sorted
with SIO_ADDRESS_LIST_SORT only when an IPv6 socket can be made; the canonical name with AI_CANONNAME (a
numeric host's is its own text, and its node carries AI_NUMERICHOST). No node: the unspecified
(AI_PASSIVE) or loopback address, IPv6 first when the IPv6 stack runs or AF_INET6 was asked for. Every
node carries the hints' socket type and protocol (0 when not given). getaddrinfo widens its strings with
the system code page, narrows the canonical names, and sets the Winsock error to its result.
GetNameInfoW: a NULL address or a short length -- WSAEFAULT; another family -- WSAEAFNOSUPPORT; the host,
unless NI_NUMERICHOST, from a reverse lookup (LookupNodeByAddr: SVCID_DNS(T_PTR) for
"d.c.b.a.in-addr.arpa.", WSASERVICE_NOT_FOUND mapped to WSAHOST_NOT_FOUND), NI_NOFQDN cutting the name
at its first dot; NI_NAMEREQD makes a failed lookup the result; without it the numeric text
(WSAAddressToStringW, port cleared) is written -- but the lookup's error stays the result unless a
service was asked for too, whose step stores its own (GetServiceNameForPort: getservbyport for TCP, UDP
with NI_DGRAM, or the number with NI_NUMERICSERV). getnameinfo calls it with buffers of its own (256
and 33 characters) and converts only after a result of 0, so a small caller buffer gives
ERROR_INSUFFICIENT_BUFFER from the conversion.

**On Windows 2000 (ExWsock, `modules/exwsock/exwsock_addrinfo.c`).** The same steps, over the same
Winsock services of Windows 2000: its name space providers do the lookups, its services database the
service names, its WSAStringToAddressW / WSAAddressToStringW the address text; numeric IPv4 hosts are
read by Windows XP's RtlIpv4StringToAddressW and the literal names by its RtlIpv6StringToAddressExW
(ExNtdll, below). Windows 2000 has no IPv6 stack: an AF_INET6 socket cannot be made, so the AAAA queries
and the sorting find nothing -- what Windows XP does when IPv6 is not installed. What a provider answers
is the provider's: for an address without a name the reverse lookup fails with WSANO_DATA on Windows XP
and with WSAHOST_NOT_FOUND on Windows 2000 (each system's own DNS provider, the same on both with and
without a network card).

**ExNtdll: Windows XP's IPv4 / IPv6 text routines (`modules/exntdll/exntdll_iptext.c`).** The sixteen
routines Windows XP added to ntdll -- RtlIpv4StringToAddress{A,W,ExA,ExW},
RtlIpv6StringToAddress{A,W,ExA,ExW}, RtlIpv4AddressToString{A,W,ExA,ExW},
RtlIpv6AddressToString{A,W,ExA,ExW} -- are now Windows XP SP3's code (reverse engineered from ntoskrnl
and ntdll 5.1.2600.5512 with their symbols; the same code in both), moved out of exntdll.c into their own
file. Holding the earlier ones to XP's ntdll in the emulator found them wrong in many places: the Ex
formatters wrote ":0" for port 0, where Windows XP writes no port; the IPv6 formatter wrote neither
Windows XP's IPv4-compatible ("::1.2.3.4"), IPv4-translated ("::ffff:0:1.2.3.4") nor ISATAP
("fe80::5efe:1.2.3.4") forms, and the mapped form also where Windows XP does not (a zero seventh group);
the IPv6 parser was a textbook one -- now it is Windows XP's state machine, which writes the groups into
the caller's buffer as it reads them, stops at the first character that does not fit and takes what it
read ("1:2:3:4:5:6:7:8:9" is an address with *Terminator at the last ":"; ":::" is "::"), reads the
last group with the C runtime's strtol / wcstol from its start (so "::0x12" is ::12, and the decimal
digits of 17 other scripts that end a group are read on, as Windows XP's wcstol reads them -- found by
running XP's wcstol over every UTF-16 code unit), and whose Ex forms have their own rules for brackets,
scope and port (an empty port after "]:" is 0); the IPv4 parser put *Terminator on the dot after a part
without digits, where Windows XP puts it after the dot; and the A forms read at most 63 or 79 characters,
a limit Windows XP does not have -- the A and W forms now share one implementation reading through a
cursor.

**Verified.** Host: `test/host/exntdll_iptext_hosttest.py` runs Windows XP SP3's ntdll and the shipped
ExNtdll in one CPU emulator and compares, for all sixteen routines, the status, *Terminator (whether it
was written, and where), every byte of every output buffer (pattern-filled, so partial writes count),
ports, scopes and *Size: hand-picked cases at every boundary of both grammars, every special form of the
formatter and its near misses, every zero run, and random texts and mutations (seeded) -- 123,086 checks,
0 failures; the routines before failed 5,085 of a quicker run's 40,774. The other ExNtdll suites pass
unchanged (12,848 and 2,032 checks). On target: `test/addrinfotest.c` (ADDRINFT.EXE) checks, on the
machine it runs on, Windows XP's results for the not-started case, the argument errors, twelve numeric
forms, "127.1", the service lookups (both protocols, one protocol, unknown, a datagram hint, numbers
with a space and a sign), the answers without a node, canonical names, IPv6 literals and
"ipv6-literal.net" names, name lookups, getnameinfo's numeric, service and reverse answers and errors,
the fallback and its service variant, and the wide functions -- Windows XP SP3 22 of 22, Windows 2000
with the new ExWsock 22 of 22 with the same values apart from each machine's own (its name and address),
without and with a network card; the ExWsock before passed 4. Acceptance run #53 (upgrade over the
Office image, with the new ExWsock and ExNtdll): ADDRINFO 22 of 22, AESPROV 20, FILECOPY 15, CRYPT32 26,
FAULTREP 8, NLSINV 6, OLEAUTI8 6384 the same, IPHLP 22, CONNECTEX 33, TCPTABLE 34, ADAPTADDR 19, CREDUI
21, STGOPT 25, XPNAMES 185, XPEXP 93, UXTHEME 69, D3D9 20, DEVMODE 27, ADSSD 32, MDUMP 29, VERSION 29 and
73, all 10 Office applications started, OFFDOC 38 of 38, the 24 system DLLs augmented; RAWINPUT 24 of 25
(one RIDEV_NOLEGACY check: Windows 2000's "Getting Started" screen had come up over the test window --
see step 2). The uninstall check after it: "the machine is as Windows had it" (the 24 originals byte for
byte, nothing of ExWrapper left).

### Steam on Windows 2000, step 5: the Windows XP functions Steam looks up at run time (ExHid, ExNtdll, ExKernel, ExWsock) (2026-12-14)

**How they were found.** A program reaches some functions not through its import table but with
GetProcAddress, by name. `tools/xp_program_import_audit.py` now takes `--xp-system32` (Windows XP's
system32, extracted): it lists the names of Windows XP functions that Windows 2000 + ExWrapper does not
export and that the images hold as text beyond their imports. Over the last Windows XP Steam client's
folder, past the names that belong to the programs' own DLLs, to Windows XP's debugging helpers (Steam
brings its own dbghelp.dll) or to DLLs Windows 2000 does not have at all (wlanapi.dll, msctf.dll), these
remained -- each checked where it is used:

* **hid.dll: HidD_SetOutputReport** (SDL2.dll, steamclient.dll, streaming_client.exe). SDL's HID support
  looks up every HidD_ function it uses when it starts and gives the support up when one is missing --
  unloading hid.dll; on Windows 2000 Steam loaded and unloaded hid.dll every three seconds (step 3's
  trace). Windows XP added three report functions to hid.dll: HidD_GetInputReport,
  HidD_SetOutputReport, HidD_GetMsGenreDescriptor (hid.dll 5.1.2600.5512, reverse engineered): each is one
  request to the HID class driver on the caller's handle -- IOCTL_HID_GET_INPUT_REPORT (0xB01A2),
  IOCTL_HID_SET_OUTPUT_REPORT (0xB0195), IOCTL_HID_GET_MS_GENRE_DESCRIPTOR (0xB01E6) -- synchronous, 1
  or 0 in EAX. ExHid (`modules/exhid/exhid.c`, a new module) sends the same requests; the augmented
  hid.dll -- now in the set, which counts 25 DLLs -- forwards the three names. Windows 2000's HID class
  driver does not know these requests (its dispatch has no case for them; Windows XP's hidclass.sys has):
  there they answer ERROR_INVALID_FUNCTION, as Windows XP answers for a device without such reports. SDL's
  HID support starts, reads and writes reports through ReadFile / WriteFile and the feature-report
  functions Windows 2000 has, as on Windows XP.
* **ntdll: NtOpenProcessTokenEx / NtOpenThreadTokenEx** (and the Zw names; libcef.dll,
  steamwebhelper.exe -- Chromium's sandbox). ExNtdll.dll had them -- but the augmented ntdll did not
  forward them, so no program found them -- as "the old services plus the attributes"; Windows XP's
  kernel (ntoskrnl 5.1.2600.5512, with its symbols) shows otherwise: the Ex
  form is the service and the old one calls it with no attributes; HandleAttributes may hold
  OBJ_KERNEL_HANDLE and nothing else -- OBJ_INHERIT included gives STATUS_INVALID_PARAMETER, checked
  before anything else -- and a user-mode caller's attributes are then dropped. So from user mode the Ex
  form is the old service once the attributes pass that check: that is what `exntdll_tokenex.c` now does
  (the version before applied OBJ_INHERIT to the handle, which Windows XP refuses). The augmented ntdll
  forwards the four names, and with them **ntdll's sixteen IPv4 / IPv6 text routines**, Windows XP's own
  code since step 4.
* **kernel32: SetProcessDEPPolicy, GetProcessDEPPolicy, GetSystemDEPPolicy** (libcef.dll,
  steamwebhelper.exe). Windows XP SP3's code (kernel32 and the kernel's MmGet/MmSetExecuteOptions,
  reverse engineered): the system policy is SharedUserData's NXSupportPolicy byte; GetProcessDEPPolicy
  asks NtQueryInformationProcess(ProcessExecuteFlags), which Windows XP's kernel answers with the calling
  process's options whatever handle it is given; SetProcessDEPPolicy refuses unknown flags
  (STATUS_INVALID_PARAMETER) and the ATL flag alone (STATUS_INVALID_PARAMETER_MIX), else sets the
  options, which the kernel refuses with STATUS_ACCESS_DENIED when they are permanent. Windows 2000 has no
  execute options: every process runs with execution allowed everywhere, unchangeably -- what Windows
  XP's kernel gives every process under the AlwaysOff policy -- and its SharedUserData ends before
  NXSupportPolicy, so the byte reads 0, AlwaysOff. `exkernel_dep.c` is Windows XP's code with those
  answers: AlwaysOff; DEP off and permanent; ERROR_INVALID_PARAMETER for bad flags,
  ERROR_ACCESS_DENIED for a change -- the error Chromium's sandbox expects from a fixed policy and
  accepts. (ExKernel had these as "contract" versions: SetProcessDEPPolicy answered
  ERROR_NOT_SUPPORTED, which Chromium treats as a failure.)
* **psapi: GetPerformanceInfo** (libcef.dll). Windows XP's code (psapi 5.1.2600.5512) reads four system
  information classes Windows 2000 serves the same way -- basic, performance, file cache, the process list
  (grown until it fits) -- and counts processes, threads and handles with its own walk: ported in
  `exkernel_psapi.c`; the augmented psapi.dll forwards it.
* **iphlpapi: CancelIPChangeNotify** (steamclient.dll, libcef.dll). Windows XP's function is one request
  to the IP driver, IOCTL_IP_CANCEL_CHANGE_NOTIFY (0x1200A4), with the caller's OVERLAPPED pointer, on the
  change-notification handle iphlpapi opens ("\\.\Ip", overlapped). `exwsock_notify.c` sends the same
  request on a handle opened the same way. Windows 2000's IP driver does not know it: a probe sent it on
  Windows 2000's iphlpapi's own handle, for a request NotifyAddrChange had left pending -- the driver
  answered ERROR_INVALID_FUNCTION and the request stayed pending, where Windows XP's driver completes it
  at once with ERROR_OPERATION_ABORTED. Windows 2000 offers no other way to withdraw one particular
  request (CancelIo withdraws every request of the calling thread on the handle; CancelIoEx came with
  Windows Vista), so the function answers as Windows 2000's driver does.

Not taken, each because Windows 2000 has nothing for it to reach and the program checks the lookup and
goes on without it:
* ImmDisableTextFrameService (imm32) and SetInputScopes (msctf.dll; both libcef.dll) belong to the Text
  Services Framework, which Windows 2000 does not have: ImmDisableTextFrameService turns it off for a
  thread through flags Windows XP's user32 and Cicero share.
* The wireless LAN API (wlanapi.dll: Wlan*; libcef.dll, steamclient.dll), which Windows XP received with
  its wireless updates and SP3 and Windows 2000 never had; both programs use it only to list wireless
  networks.
* DirectX 8 and 9's DirectSoundCreate8 and DirectSoundCaptureCreate8 (dsound.dll; SDL2.dll), GetDeviceID
  (dsound.dll; libcef.dll) and DirectInput8Create (dinput8.dll; GameOverlayRenderer.dll, the in-game
  overlay): Windows 2000's own DirectX is version 7, and these come with Microsoft's DirectX 9.0c
  runtime for Windows 2000, which supplies them when it is installed. Without it SDL finds no DirectX 8
  sound and plays through its next driver, waveOut; the overlay's DirectInput 8 matters only inside a
  game that itself needs DirectX 8 or later.
* The debugging functions named by Steam's own dbghelp.dll and the programs that use it: Windows XP's
  debug-object services (NtCreateDebugObject, DbgUi*, DebugActiveProcessStop, DebugSetProcessKillOnExit,
  DebugBreakProcess -- Windows 2000's kernel has no debug objects; ExKernel's DebugBreakProcess, which
  breaks into a process whether or not a debugger is attached, is not forwarded, because Windows XP's
  breaks only into a process being debugged) and the Sym* functions of newer dbghelp builds, which
  Steam's crash handler finds in the dbghelp.dll Steam brings with it.

After step 5 the audit's run-time list over Steam's folder holds only these and words other Windows XP
DLLs happen to export (DllMain, Initialize, Encrypt, ...); WSPStartup among them is Windows XP's
mswsock.dll's, which Windows 2000's TCP/IP provider, msafd.dll, answers since step 1; SRSetRestorePointW,
which the controller driver's co-installer (WdfCoinstaller01009.dll) looks up, is System Restore's, which
Windows 2000 does not have.

**Verified.** `test/xplookupstest.c` (XPLOOKT.EXE, in GOFFAES3 after ADDRINFT) looks every name up where
a program looks it up -- ntdll, kernel32, psapi, hid, iphlpapi -- and holds each answer to the system's
own: NtOpenProcessTokenEx / NtOpenThreadTokenEx and their Zw names against the old services and
Windows XP's attribute rules (0 and OBJ_KERNEL_HANDLE open the token, not inheritable; OBJ_INHERIT and
OBJ_CASE_INSENSITIVE STATUS_INVALID_PARAMETER, also with a bad TokenHandle, which alone gives
STATUS_ACCESS_VIOLATION; a thread without a token STATUS_NO_TOKEN; an impersonating thread's token, as
itself and as the thread); the IP text routines through ntdll; the DEP functions against the machine's
own policy byte, a change refused with ERROR_ACCESS_DENIED where the policy is AlwaysOff or AlwaysOn;
each HID device's three reports through the function and through the same request sent to the driver
directly; GetPerformanceInfo against the system information classes; CancelIPChangeNotify on a pending
NotifyAddrChange request against the IP driver's direct answer for a second one. Windows XP SP3: 13 of 13
-- OptIn, so the fixed-policy check does not run; the tablet's HID driver refuses the three reports
(ERROR_INVALID_FUNCTION), as Windows 2000's does; the cancelled request ends at once with
ERROR_OPERATION_ABORTED. Windows 2000 + ExWrapper (upgrade acceptance runs #54 and #55): 14 of 14 --
AlwaysOff, DEP off and permanent, a change refused with ERROR_ACCESS_DENIED; the HID answers the
driver's own; the file-cache class answering 36 bytes (and 12 to a shorter buffer) exactly as Windows
XP's kernel does, with the system cache in pages at offset 0x14; CancelIPChangeNotify ERROR_INVALID_FUNCTION
with the request left pending, exactly as the driver answers directly. Run #54 passed everything else as
before (OSMOKE 10 of 10, OFFDOC 38 of 38, the 25 system DLLs augmented, hid.dll among them) but one
RIDEV_NOLEGACY sample that Windows 2000's "Getting Started" screen disturbed (step 2, "RIDEV_NOLEGACY in
the acceptance runs"); run #55, with the raw input test taking a disturbed sample again, passed
everything, RAWINPUT 25 of 25 (the updated test: 25 of 25 on Windows XP SP3 too). The uninstall checks
after runs #54 and #55: "the machine is as Windows had it" -- 25 originals compared, hid.dll and
psapi.dll among them. Steam on the run #54 machine, under LTRACE for four minutes: hid.dll loaded once, with ExHid.dll,
and kept -- 96 DLL loads and one unload, where step 3's trace had 170 loads and 77 unloads, 76 of each
hid.dll's --, the window as on Windows XP, no unhandled exception.

### Steam on Windows 2000, step 6: WMI's connection flags -- Windows XP's WBEM_FLAG_CONNECT_USE_MAX_WAIT (ExWbem) (2026-12-14)

**How it was found.** Steam's start under LTRACE on Windows XP and on Windows 2000 + ExWrapper
(step 5's machine), the loaded DLLs compared: Windows XP's Steam.exe loaded WMI's client side in full
-- wbemprox.dll and wbemcomn.dll, then wbemsvc.dll and fastprox.dll, which come only with a working
connection and its results --, Windows 2000's stopped after wbemprox.dll and wbemcomn.dll, without a
word in the debug output. A probe running the WMI queries steamclient.dll holds as text
(Win32_BaseBoard, Win32_ComputerSystem, Win32_DiskDrive, Win32_DiskPartition, Win32_PhysicalMedia,
Win32_VideoController, Win32_BIOS, Win32_NetworkAdapter's GUID) gave the same answers on both systems
but for Win32_PhysicalMedia, a class Windows XP's WMI added (Windows 2000: WBEM_E_INVALID_CLASS), and
Win32_NetworkAdapter's GUID and PhysicalAdapter, Windows Vista's (WBEM_E_INVALID_QUERY on both); the
difference was in the connection. steamclient.dll, disassembled where it names Win32_BIOS: Steam reads
the BIOS's Manufacturer and SerialNumber through `IWbemLocator::ConnectServer(ROOT\CIMV2, ...,
lSecurityFlags = 0x80, ...)` -- WBEM_FLAG_CONNECT_USE_MAX_WAIT -- then CoSetProxyBlanket (NTLM, call
level, impersonation) and an ExecQuery that returns at once and goes forward only; on any failure it
goes on with the two strings empty, silently. Through WbemScripting the same connection answers
WBEM_E_INVALID_PARAMETER (0x80041008) on Windows 2000 for every flag (0x40, 0x80, 0x100) and succeeds
on Windows XP SP3 for each (with 0x40, repository only, the query of a class a provider serves then
fails, 0x8004100A).
(Steam's own logs were not read: the Steam folder holds the user's account data.)

**The two systems' code** (wbemprox.dll with its symbols: Windows 2000 SP4's 5.0.2195, Windows XP SP3's
5.1.2600.5512). Windows 2000's CDCOMTrans::ConnectServer returns WBEM_E_INVALID_PARAMETER for any
lSecurityFlags before anything else. Windows XP's CLocator::ConnectServer refuses a missing namespace
or result pointer (WBEM_E_INVALID_PARAMETER), and CDCOMTrans::DoConnection makes one attempt and, when
it fails with RPC_S_CALL_FAILED (0x800706BE), a second one 5 seconds later. Each attempt
(DoActualConnection) activates the WMI service's login object (DoCCI: CoCreateInstanceEx of
CLSID_WbemLevel1Login) and logs in (IWbemLevel1Login::NTLMLogin) with the flags less
WBEM_FLAG_CONNECT_USE_MAX_WAIT: 0x40 and 0x100 are for the service, 0x80 never reaches it. With 0x80,
DoCCI bounds the activation: an auto-reset event (none: WBEM_E_OUT_OF_MEMORY),
CoEnableCallCancellation on the calling thread, a thread (none: WBEM_E_OUT_OF_MEMORY) that waits 60
seconds for the event and, if it is not set by then, joins the multithreaded apartment and cancels the
calling thread's outstanding call (CoGetCancelObject, ICancelMethodCalls::Cancel(0)); after the
activation CoDisableCallCancellation, the event set, the thread waited for. (Windows XP first asks the
WMI service's own module, wmisvc.dll, whether the service is shutting down -- only when that module is
loaded in the process; Windows 2000 has no wmisvc.dll, so the question never arises there.) Windows
2000's ole32 has the call-cancellation functions (they came with Windows 2000).

**ExWbem** (`modules/exwbem/exwbem.c`, a new module, an in-process COM server in system32\wbem like
ExWrapper's wmiutils.dll) is CLSID_WbemLocator's server while ExWrapper is installed. Its locator wraps
Windows 2000's own -- created through the DllGetClassObject of the wbemprox.dll registered before --
and is Windows XP's CLocator::ConnectServer around it: the argument check, DoConnection's single retry
and, for WBEM_FLAG_CONNECT_USE_MAX_WAIT, DoCCI's bounded wait, handing Windows 2000's locator the flags
without 0x80. The login type, the security, the activation and the login are Windows 2000's code.
Windows 2000's locator activates and logs in inside one method, so the 60-second window covers both
where Windows XP's covers the activation alone (narrowing it would mean changing a function pointer
private to Windows 2000's wbemprox.dll): a login that alone outlasts the window is cancelled here where
Windows XP would keep waiting; within the window the answers are the same. 0x40 and 0x100 ask the WMI
service for modes Windows 2000's does not have, and Windows 2000's locator's refusal is the answer.
QueryInterface (IUnknown and IWbemLocator only), the class factory (CLASS_E_NOAGGREGATION, LockServer)
and DllCanUnloadNow behave as both systems' do; Windows 2000's wbemprox.dll, once loaded by ExWbem,
stays loaded with the process (ExWbem's locators hold its objects). **Registration**:
DllRegisterServer points `CLSID\{4590F811-1D3A-11D0-891F-00AA004B2E24}\InprocServer32` at ExWbem.dll
-- its path as loaded, so in any Windows folder and language -- and keeps the server before in that
key's value `ExWrapperPreviousServer` (once: an upgrade's second registration keeps the first record);
DllUnregisterServer puts it back unless the class has been registered elsewhere since (a repair of
WMI), and removes the record. The installer registers the COM servers it copies into system32\wbem and
unregisters them at uninstall, so the installer itself is unchanged; `build/assemble_package.sh` puts
ExWbem.dll into the package's wbem\ folder. The other two classes of Windows 2000's wbemprox.dll (its
DCOM transport and address resolver, which its locator creates through COM) stay registered to it.
`harness/uninstall_offline_check.py` now also compares the class's registration with the clean image's.

**Verified.** `test/wmiflagstest.c` (WMIFLAGT.EXE, in GOFFAES3 after XPLOOKT): the locator as programs
create it; ROOT\CIMV2 with no flag and with WBEM_FLAG_CONNECT_USE_MAX_WAIT, each with the proxy blanket
WMI clients set (impersonation; without it both systems refuse the query, WBEM_E_ACCESS_DENIED) and
Win32_BIOS answering; Steam's sequence call for call, Manufacturer and SerialNumber read; no namespace
or no result pointer refused; 0x40, 0x100 and each with 0x80 answered as the system's own wbemprox.dll
(loaded directly from system32\wbem) answers them without 0x80; the class factory and the interfaces.
Windows XP SP3: 8 of 8. Windows 2000 with ExWbem registered by hand on the run #55 machine: the same
answers (Steam's BIOS read: VT_NULL for both strings on the test machines' BIOS, as on XP), with 0x40
and 0x100 refused as Windows 2000's own locator refuses them; without ExWbem the flag and Steam's read
fail (0x80041008). The bounded wait (`WMIFLAGT.EXE /timeout`, a lab check: the threads of the process
running the WMI service suspended, a connection with 0x80 made, the threads resumed): Windows XP SP3
returns RPC_E_CALL_CANCELED (0x80010002) after 60,015 ms, Windows 2000 + ExWbem RPC_E_CALL_CANCELED after
60,000 ms; a plain connection works again afterwards on both. Upgrade acceptance run #56 (the package
with ExWbem, registered by the installer: "server=ExWbem.dll previous=wbemprox.dll"): WMIFLAG 8 of 8,
every other test as before -- XPLOOKUP 14, RAWINPUT 25, OSPP.VBS /dstatus through WMI, all 10 Office
applications, OFFDOC 38 of 38, the 25 system DLLs augmented; the uninstall check after it: "the machine
is as Windows had it", CLSID_WbemLocator's registration Windows' own again and ExWbem.dll gone. Steam
on the run #56 machine, under LTRACE: ExWbem.dll, wbemprox.dll, wbemcomn.dll, then wbemsvc.dll and
fastprox.dll -- the BIOS connection and its results, the WMI DLLs Windows XP's Steam.exe loads --, 99
DLL loads, no unhandled exception.

### Steam on Windows 2000, step 7: Steam's web browser -- Windows XP's JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE (ExKernel, ExSvcHost) (2026-12-15)

**How it was found.** Steam's store, community and sign-up pages are drawn by its web helper
(`bin\cef\cef.winxp\steamwebhelper.exe` with `libcef.dll`: Chromium Embedded 3.2623, Chromium 49, the
last Chromium for Windows XP). Steam starts it at once when its browser is enabled -- and it enables
it only on a processor with SSE2: `bin\chromehtml.dll` (reverse-engineered, the check next to the
"-no-browser ... unconditionally disables CEF" switch) reads tier0's CPUInformation and leaves the
browser off without SSE2, which Chromium 49 requires. The lab's virtual machines emulate a Pentium III
(no SSE2), so in every run before this one the browser was off on Windows XP and Windows 2000 alike
("The Steam Browser is disabled" for the "CREATE NEW ACCOUNT" page) and the web helper never ran. Any
machine a user runs Steam on has SSE2. With the lab CPU given SSE2 (QEMU `-cpu pentium3,+sse2`), Steam
under LTRACE, "CREATE NEW ACCOUNT" pressed:
* Windows XP SP3: the web helper starts with Steam, its page renderer (`--type=renderer`, sandboxed)
  when the page opens, and the page shows Steam's own error page "Error Code: -106" (the lab machine has
  no network: net::ERR_INTERNET_DISCONNECTED).
* Windows 2000 + ExWrapper: the web helper starts the same way, but at the click its log says
  `child_process_launcher.cc(443)] Failed to launch child process`, no renderer process appears, and
  the page stays black.

Chromium's sandbox puts every sandboxed process in a job object of its own (sandbox::Job::Init,
JOB_LOCKDOWN): JOB_OBJECT_LIMIT_DIE_ON_UNHANDLED_EXCEPTION | JOB_OBJECT_LIMIT_ACTIVE_PROCESS |
JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE, LimitFlags 0x2408, so that the sandboxed processes end with the
browser that started them. On Windows 2000 that SetInformationJobObject fails, and with it the launch.
Confirmed live with gdb on QEMU's stub: a breakpoint at Windows 2000's kernel32!SetInformationJobObject
taking 0x2000 out of that one call, and the sandboxed renderer started -- the rest of the sandbox's
set-up succeeded on Windows 2000's kernel -- and the page was drawn.

**The two kernels** (reverse-engineered, ntoskrnl 5.0.2195 of SP4 and 5.1.2600.5512):
* NtSetInformationJobObject: the valid LimitFlags are `~(((class != 2) - 1) & 0xFFFFC100) + 0x3FFF`
  on XP -- 0x3FFF for JobObjectExtendedLimitInformation, 0xFF for the basic class -- and the same
  expression with 0xE100 + 0x1FFF on Windows 2000: 0x1FFF and 0xFF. KILL_ON_JOB_CLOSE (0x2000) is the
  one difference, refused with STATUS_INVALID_PARAMETER. On both, the handle is referenced
  (JOB_OBJECT_SET_ATTRIBUTES, PsJobType) before the flags are validated, a basic-class set keeps the
  job's extended flags, and an extended-class set replaces all of them.
* NtQueryInformationJobObject: the basic and the extended class both return the job's whole
  LimitFlags.
* PspJobClose, the job type's close procedure: when the LAST handle is closed and the flag is set,
  PspTerminateAllProcessesInJob(job, STATUS_SUCCESS, FALSE) -- every process of the job ends with exit
  code 0 -- before the completion port is let go. Windows 2000's PspJobClose only lets the port go.

**What ExWrapper does.** The flag's validation and report are the job's API; the kill is a kernel
event Windows 2000 has no hook for. So the work is split as ExWrapper already splits XP's memory
condition events:
* The augmented kernel32 forwards SetInformationJobObject and QueryInformationJobObject to ExKernel
  (`modules/exkernel/exkernel_jobclose.c`; KERNEL32_REDIRECTS, the originals kept at the ordinal-only
  aliases 1137 and 1138; `exkernel_native.c` now finds every ExKernel original, CopyFileEx's too). For
  the extended class with the flag, ExKernel first asks the ExSvcHost service to GUARD the job, then
  Windows 2000's routine sets the other limits from a copy without the flag; if that fails, the job is
  put back as it was and Windows 2000's error returned -- the call changes nothing, as on XP. An
  extended set without the flag stops the guard (UNGUARD). A basic or extended limit query adds the
  flag when the service guards the job (a NULL handle: the caller's own job). Every other class goes to
  Windows 2000's routine untouched.
* ExSvcHost (`modules/exsvchost/exsvchost_jobclose.c`, the protocol in `include/exjobclose.h`), the
  LocalSystem service that runs for the life of the system, takes its own handle to each guarded job.
  Its handle is counted in the job's handle count: when that count is down to 1, every program handle
  is gone -- the moment XP's PspJobClose runs -- and it ends the job's processes,
  TerminateJobObject(job, 0), and closes its handle. It looks at once when a process that asked for a
  guard ends (the usual end of a job's last handle: the browser ended or crashed) and every 200 ms
  while it guards any job. Jobs are told apart by the object's kernel address in the system handle
  table (NtQuerySystemInformation class 16, the service's own handle's entry).
* The request goes over a named pipe. The service opens the requesting process while impersonating
  the pipe client -- so a client names only a process it could open for PROCESS_DUP_HANDLE itself --
  and takes the job handle from it, requiring what the kernel requires: a job handle
  (ERROR_INVALID_HANDLE otherwise, the kernel's answer for a wrong type), JOB_OBJECT_SET_ATTRIBUTES to
  guard or unguard (ERROR_ACCESS_DENIED), JOB_OBJECT_QUERY to ask. The service's own handle gets
  JOB_OBJECT_TERMINATE from the service's rights, because XP's kernel needs no access to end the
  processes. NETWORK is denied the pipe. A calling thread's impersonation is set aside for the request
  and put back after it. The service has one pipe instance and drops a client that has not sent its
  request within 2 seconds, so that one slow client cannot hold it; ExKernel writes the request and
  reads the answer separately, and sends a request that never reached the pipe again on a new
  connection, at most three times (added after acceptance run #61, step 9 below).

Where it differs from Windows XP, each noted in the sources: a handle closed by a program that keeps
running ends the job's processes up to 200 ms later (on XP during the CloseHandle itself; a program's
end is seen at once); a NAMED job's name stays reachable until the service lets the job go (on XP it
goes with the last program handle); a program calling ntdll's NtSetInformationJobObject itself still
meets Windows 2000's kernel (kernel32's callers -- Chromium's sandbox among them -- do not); and with
the service stopped the flag is refused with ERROR_SERVICE_NOT_ACTIVE rather than accepted without the
behaviour it asks for. Windows 2000's own users of the two functions (winlogon.exe, rpcss.dll,
appwiz.cpl, perfproc.dll) set and query other limits and are passed through.

**Not taken yet: network location awareness.** On Windows 2000 the web helper's log also says
`network_change_notifier_win.cc(170)] WSALookupServiceBegin failed with: 10108`: Chromium asks
Windows XP's Network Location Awareness namespace (NS_NLA, served by XP's mswsock.dll and its NLA
service) whether any network is connected; Windows 2000 has no such namespace provider
(WSASERVICE_NOT_FOUND), so Chromium takes the connection type as unknown -- that is, online. With a
network nothing changes; without one Steam's page says "Error Code: -105" (the name lookup failed)
where Windows XP says "-106" (no connection), and pages see navigator.onLine as true. Windows XP's NLA
(a namespace provider and a service) is one of the next pieces for Steam's browser -- done in step 9,
below.

**Found for the next step: SHA-2 certificate signatures.** Chromium has the operating system verify a
server's certificate chain (crypt32's CertGetCertificateChain). Windows 2000's crypt32 knows no SHA-2
signature algorithm: its OID table ends at sha1RSA (1.2.840.113549.1.1.5), where Windows XP SP3's has
sha256RSA, sha384RSA and sha512RSA (1.2.840.113549.1.1.11 to .13) and the SHA-2 hashes
(2.16.840.1.101.3.4.2.1 to .3), verified with the PROV_RSA_AES provider. Steam's HTTPS pages (and any
site whose certificate is signed with SHA-256) need Windows XP SP3's SHA-2 support in crypt32 -- done in
step 8, below.

**Verified.** `test/jobclosetest.c` (JOBCLOSE.EXE, in GOFFAES3 after WMIFLAGT; it starts copies of
itself as job members and as a job's owner): the flag set, reported by the extended and the basic
query, kept by a basic set, cleared by an extended set; the basic class's refusal and an unknown flag's
(ERROR_INVALID_PARAMETER, the job left as it was -- unmarked, or still marked); an event handle and a
closed handle value (ERROR_INVALID_HANDLE); a handle without JOB_OBJECT_SET_ATTRIBUTES
(ERROR_ACCESS_DENIED); a member and the process it started ended with exit code 0 when the job's only
handle is closed; a member running on while a second handle is open and ended when that one is closed;
a member running on without the flag; a member ended, exit code 0, when the process holding the job's
only handle is ended with TerminateProcess; a member asking about its own job (a NULL handle) told the
flag. Windows XP SP3: 16 of 16, the members ended within the CloseHandle (0 ms). Upgrade acceptance run
#57 (Windows 2000 + the package; the augmented kernel32's two new forwarders in place, 25 system DLLs
augmented): JOBCLOSE 16 of 16, the same answers -- the members ended 141 ms after an explicit close (the
service's look every 200 ms) and 16 ms after their owner was ended (the service waits on it) -- and
every other test as before: XPLOOKUP 14, WMIFLAG 8, RAWINPUT 25, ADDRINFO 22, CONNECTEX 33, CREDUI 21,
STGOPT 25, XPNAMES 185, XPEXP 93, UXTHEME 69, D3D9 20, DEVMODE 27, ADSSD 32, MDUMP 29, VERSION 29 and
73, all 10 Office applications, OFFDOC 38 of 38. The uninstall check after it: "the machine is as Windows
had it". Steam on the run #57 machine, the lab CPU given SSE2, under LTRACE, "CREATE NEW ACCOUNT" pressed: the web helper starts with Steam, the sandboxed renderer at the click (as on Windows XP), and the page shows Steam's error page, "Error Code: -105" -- Windows XP's says -106, the network location difference above.

### Steam on Windows 2000, step 8: Steam's secure pages -- Windows XP SP3's SHA-2 certificate signatures in crypt32 (the installer registers XP's algorithm entries; ExAdvapi's PROV_RSA_AES verifies) (2026-12-15)

**How it was found.** Chromium -- Steam's web helper -- has Windows judge every secure page's certificate:
crypt32's CertGetCertificateChain builds the chain and CertVerifyCertificateChainPolicy with
CERT_CHAIN_POLICY_SSL accepts or refuses it. Today every web site's certificate, and the intermediate
certificates above it, are signed with SHA-256 (sha256RSA), some with SHA-384. `test/certsha2test.c`
(CERTSHA2.EXE, new) asks crypt32 those questions for test certificates -- a root and a server
certificate for each of SHA-1 (the control), SHA-256, SHA-384 and SHA-512, made by
`test/host/make_sha2_test_certs.py` (public data only, the keys never stored):
* Windows XP SP3: the OID table has sha256RSA / sha384RSA / sha512RSA and the sha256 / sha384 / sha512
  hashes; every signature verifies, a damaged signature and the wrong key are refused with
  NTE_BAD_SIGNATURE; the chain's only error is the untrusted test root (CERT_TRUST_IS_UNTRUSTED_ROOT);
  the SSL policy accepts it when an unknown root is allowed, refuses it with CERT_E_UNTRUSTEDROOT
  otherwise and with CERT_E_CN_NO_MATCH for another server name. CryptHashCertificate and
  CryptHashToBeSigned give the SHA-2 digests through a PROV_RSA_AES context -- and with no context
  refuse SHA-2 with NTE_BAD_ALGID: their default context is PROV_RSA_FULL, which has no SHA-2, on XP too.
* Windows 2000 + ExWrapper (the run #57 machine): no SHA-2 entry in the OID table; every SHA-2 signature
  refused with NTE_BAD_ALGID; the chain marked CERT_TRUST_IS_NOT_SIGNATURE_VALID (0x8 on the server
  certificate, 0x28 for the chain) and the SSL policy's answer TRUST_E_CERT_SIGNATURE (0x80096004) --
  for Chromium net::ERR_CERT_INVALID, on every secure page. SHA-1 the same as on XP.

**The two crypt32s** (reverse-engineered, 5.131.2195.6926 of Windows 2000 SP4 Rollup 1 and
5.131.2600.5512 of XP SP3):
* CryptVerifyCertificateSignatureEx is the same code in both. The signature algorithm's OID entry gives
  the hash ALG_ID, and its ExtraInfo the public key ALG_ID, flags and -- the third DWORD -- the CryptoAPI
  provider type to verify with. With no provider given, crypt32 first looks for a default context a
  program installed (CryptInstallDefaultContext), then acquires a CRYPT_VERIFYCONTEXT of that provider
  type, and only without one falls back to I_CryptGetDefaultCryptProv; it imports the issuer's key,
  hashes and verifies there. The chain engine calls it with no provider for every certificate it links.
* CryptHashCertificate, CryptHashToBeSigned and I_CryptGetDefaultCryptProv are the same code in both.
* The OID tables, compared entry by entry (every CRYPT_OID_INFO of the two DLLs, 218 and 228): XP SP3
  has exactly ten more, and nothing else differs --

  | group | OID | name | ALG_ID | ExtraInfo |
  |---|---|---|---|---|
  | hash (1) | 2.16.840.1.101.3.4.2.1 / .2 / .3 | sha256 / sha384 / sha512 | CALG_SHA_256 / 384 / 512 | -- |
  | signature (4) | 2.16.840.1.101.3.4.2.1 / .2 / .3 | sha256NoSign / sha384NoSign / sha512NoSign | the same | CALG_NO_SIGN |
  | signature (4) | 1.2.840.113549.1.1.11 / .12 / .13 | sha256RSA / sha384RSA / sha512RSA | the same | CALG_RSA_SIGN, 0, PROV_RSA_AES |
  | RDN attribute (5) | 2.5.4.5 | SERIALNUMBER | -- | CERT_RDN_PRINTABLE_STRING, 0 |

  (SERIALNUMBER is the subject attribute of every Extended Validation certificate; with it
  CertNameToStr / CertStrToName know it by that name.)
* CryptFindOIDInfo on Windows 2000 also reads the entries registered on the machine with
  CryptRegisterOIDInfo (HKLM\SOFTWARE\Microsoft\Cryptography\OID\EncodingType 0\CryptDllFindOIDInfo\
  `<OID>!<group>`: Name, Algid, ExtraInfo, Flags), which every process loads the first time it looks an
  OID up: those flagged CRYPT_INSTALL_OID_INFO_BEFORE_FLAG are searched before the compiled-in table,
  the others after it, each list in registry order (the key names sorted).

So what Windows XP SP3 added for SHA-2 certificates is data -- the ten table entries -- and a
PROV_RSA_AES provider that has SHA-2, which ExAdvapi already is (`modules/exadvapi/exadvapi_aesprov.c`:
SHA-256/384/512, RSA public key import, PKCS #1 v1.5 verification with each hash's DigestInfo).

**What ExWrapper does.** The installer registers Windows XP SP3's ten entries through crypt32's own
CryptRegisterOIDInfo (`modules/exsetupgui/exoidinfo.c`, Section 10e of exwrapsetup.c): the same names,
ALG_IDs and ExtraInfo bytes. No key of the ten can match a Windows 2000 entry, so only their order among
themselves matters, and XP's answers are kept where several share a key by registering the hashes and
the NoSign entries before the table and the RSA signatures and SERIALNUMBER after it: a search by
CALG_SHA_256 across all groups (CryptFindOIDInfo with group 0) finds the hash, as on XP, where the hash
group is searched first; in the signature group it finds sha256NoSign (it precedes sha256RSA in XP's
table); and a search for the OID 2.16.840.1.101.3.4.2.1 across all groups finds the hash.
(CertAlgIdToOID and CertOIDToAlgId search group by group and give XP's answers either way.) Windows 2000's crypt32, unchanged, then verifies a
SHA-2 signature exactly as XP's does: through a PROV_RSA_AES verification context, which the augmented
advapi32 gives to ExAdvapi's provider -- in every program, the chain engine included. A registration
the machine already has is never touched (another program's stays its own, an earlier ExWrapper
installation's stays ExWrapper's while unchanged); the entries ExWrapper registers are recorded in the
install record, and the uninstall removes each one still as ExWrapper registered it. The setup log says
"Windows XP SP3 certificate algorithms (SHA-2)" (in the Windows language, 15 languages), each entry's
outcome goes to wfptrust.log.

Where it differs from Windows XP: the entries are registered values, not compiled in, so
CryptEnumOIDInfo lists them where crypt32 lists registered entries, and a program that unregisters OID
information could remove them (as it could any registration); and in the time between the install and
its restart the entries are there while the augmented advapi32 is not yet: crypt32 then finds no
PROV_RSA_AES provider, falls back to its default one, and SHA-2 is refused with NTE_BAD_ALGID as before
the install.

Root certificates need nothing new: Windows 2000 SP4's crypt32 already has Windows XP's automatic
root update (the AuthRoot store, authrootstl.cab from the same Windows Update address), the same code
as XP SP3's.

**Verified.** CERTSHA2 (in GOFFAES3 after JOBCLOSE), 103 checks. For each of SHA-1, SHA-256, SHA-384
and SHA-512: the OID table -- the signature algorithm by OID and by its two ALG_IDs, the hash by OID,
ALG_ID and name, and where entries share a key the one XP finds (by ALG_ID across all groups, by ALG_ID
in the signature group, by the hash OID across all groups; CertAlgIdToOID, CertOIDToAlgId) --, both
signature functions on the server certificate and the self-signed root, a damaged signature and the
wrong key refused, the four hash checks, the chain and the three SSL policy answers; and SERIALNUMBER's
entry, with a name holding it encoded (CertStrToNameW) and written back (CertNameToStrW). Windows XP
SP3: 103 of 103. (The test's first version expected the SHA-2 hashes through crypt32's default context
to work; XP SP3 refuses them with NTE_BAD_ALGID, and the test now expects XP's answer.) Windows 2000 +
ExWrapper before this step (the run #57 machine, the first version's 72 checks): 21 passed -- every
SHA-1 check and the decoding of the SHA-2 certificates -- and every other SHA-2 check failed (51). The
ten entries put on the run #57 machine by hand (regedit, the values CryptRegisterOIDInfo writes; the
test's 80-check version): 80 of 80. Upgrade acceptance run #58 (Windows 2000 + the package, the
installer registering the entries -- its log: "Windows XP SP3 certificate algorithms (SHA-2) ... Done"):
CERTSHA2 103 of 103, the same answers as Windows XP SP3, and every other suite as before -- JOBCLOSE 16,
WMIFLAG 8, XPLOOKUP 14, ADDRINFO 22, ADAPTADDR 19, CONNECTEX 33, TCPTABLE 34, RAWINPUT 25, CREDUI 21,
STGOPT 25, CRYPT32 26, AESPROV 20, XPNAMES 185, XPEXP 93, UXTHEME 69, D3D9 20, DEVMODE 27, ADSSD 32, MDUMP
29, VERSION 29 and 73, all 10 Office applications, OFFDOC 38 of 38. The uninstall check after it:
"the machine is as Windows had it" -- the ten entries gone, crypt32's registered entries the ones the
clean Windows 2000 image has, and the 25 system DLLs Windows' own originals. Steam on the run #58 machine (the
lab CPU given SSE2; an RTL8139 card on QEMU's user network with no way out but one forwarded port; the
guest's hosts file pointing store.steampowered.com at the lab's HTTPS server, whose chain is built as a
web site's is -- root signed with SHA-256, intermediate signed with SHA-384, server certificate signed
with SHA-256 -- and whose root was put in the machine's root store), "CREATE NEW ACCOUNT" pressed:
Steam's browser opens https://store.steampowered.com/join/ with its padlock and draws the page; the
lab server logged the request.

### Steam on Windows 2000, step 9: Windows XP's Network Location Awareness -- the NS_NLA name space provider (ExWsock), WSANSPIoctl over Windows 2000's name space queries, the NLA service (ExSvcHost) (2026-12-15)

**How it was found.** After step 7, Steam's web helper writes one line on Windows 2000 that it does not
write on Windows XP: `network_change_notifier_win.cc(170)] WSALookupServiceBegin failed with: 10108`.
Chromium asks Windows XP's Network Location Awareness name space (NS_NLA) whether any network is
connected -- WSALookupServiceBeginW with dwNameSpace NS_NLA and LUP_RETURN_ALL, then one
WSALookupServiceNextW for a name -- and keeps a lookup open with WSANSPIoctl(SIO_NSP_NOTIFY_CHANGE) to
hear of every change. Windows 2000 has no NS_NLA provider (WSASERVICE_NOT_FOUND), so Chromium takes
the connection type as unknown, that is online: without a network Steam's pages said "Error Code: -105"
(the name lookup failed) where Windows XP says "-106" (no connection: ERR_INTERNET_DISCONNECTED), and
navigator.onLine stayed true.

**Windows XP's NLA** is two halves of one DLL, mswsock.dll 5.1.2600.5512, reverse-engineered routine by
routine with its public symbols (the names are in the files' headers):
* the **name space provider** every program loads (NSPStartup, provider {6642243A-3BA8-4AA6-BAA5-
  2E0BD71FDD83}, name space 15, "Network Location Awareness (NLA) Namespace" in Winsock's catalog). It
  keeps no network data: it connects once per process to the service's LPC port \NLAPublicPort
  (starting the service when it cannot), maps the section the service hands over with the connection --
  one serial number, the version of the current data -- and, for a lookup, the networks data section
  (fast) or, with LUP_DEEP, the lengthy one; it reads the user's friendly names
  (HKCU\Software\Microsoft\Windows NT\CurrentVersion\Network\Location Awareness: network name ->
  friendly name) itself. Each lookup keeps a copy of what it enumerates and of what it reported
  before, so that after a change WSALookupServiceNext reports what changed: networks gone
  (RESULT_IS_DELETED), changed (RESULT_IS_CHANGED: another friendly name) and new (RESULT_IS_ADDED).
  Its NSPIoctl asks the service, over the port, to complete a notification -- by event, APC,
  completion port or window message -- when the data's serial number or the user's key changes.
* the **NLA service** ("Nla", svchost -k netsvcs, manual start): the waitable LPC ports \NLAPublicPort
  (everyone) and \NLAPrivatePort (administrators and the system accounts: 802.1X locations, the DHCP
  client's address datagrams), 0x48-byte messages ('WsMb'); UpdateAddrsFast builds the networks: one
  per adapter with an address, named after its DNS suffix (Tcpip\Parameters\Interfaces\{adapter}\Domain,
  else DhcpDomain) or its subnet (address AND mask), with an NLA_INTERFACE blob (the interface type,
  speed and adapter name) and the 802.1X location when there is one; the all-users friendly names
  (HKLM, same path) that name no connected network are networks of their own. UpdateAddrsSlow, for
  LUP_DEEP, adds NLA_CONNECTIVITY to each adapter's network: ad hoc (no gateway, a link-local address,
  a DNS server 0.0.0.0 or 127.0.0.1), managed (WINS, or the domain's _ldap._tcp SRV record found through
  the adapter's DNS servers) or unknown; the Internet reachable (time.windows.com, or the
  InternetDNSLookup name under Nla\Parameters, resolves -- on the network GetBestInterface routes it
  through), not reachable (it does not resolve) or unknown; and the ICS beacon's blob.
* ws2_32's half: WSANSPIoctl (XP's: argument checks, the query's one provider with an NSPIoctl), and
  NSQUERY::LookupServiceNext, which after a notification goes back to that provider -- an enumeration
  that ended moves on to the next provider and would never hear what changed.

Every primitive this uses is in Windows 2000: NtCreateWaitablePort, NtConnectPort,
NtRequestWaitReplyPort, NtReplyWaitReceivePort, NtAcceptConnectPort, sections, RegisterWaitForSingleObject,
RegNotifyChangeKeyValue, GetAdaptersInfo, GetIfEntry, GetPerAdapterInfo, GetBestInterface, DnsQuery,
NotifyAddrChange; ws2_32's catalog takes name space providers (WSCInstallNameSpace).

**What ExWrapper does.**
* `modules/exwsock/exwsock_nla.c`: the provider -- ExWsock's NSPStartup and its routines, XP's code
  with XP's checks, sizes and errors. Windows 2000's ws2_32 hands a provider a routine table without
  XP's NSPIoctl member (0x2C bytes), so NSPStartup fills what the table holds, as XP's providers do.
* `modules/exwsock/exwsock_nsquery.c`: WSANSPIoctl -- XP's argument checks over Windows 2000's own
  NSQUERY (the layouts of 5.0.2195.6601's query and provider objects, checked by their signature):
  the one provider whose routines are ExWsock's NLA provider, the query's call counter kept as
  Windows 2000's ws2_32 keeps it, a query ended meanwhile deleted as it deletes one -- and XP's mark:
  a lookup notified of a change goes back to the NLA provider once it reported everything. Windows
  2000's lookup object has no room for the mark and its WSALookupServiceNext may not be replaced
  (below), so the provider's lookup keeps the mark and a link to the Windows 2000 lookup
  (`exwsock_nsquery.h`): WSANSPIoctl makes the provider current again when the lookup has none, and
  whenever the marked provider's NSPLookupServiceNext fails while it is the lookup's last provider --
  the moment Windows 2000 is about to leave the lookup without one -- it makes current a second
  provider state for the same provider lookup, kept in its own lookup and never on the list (its
  successor is the list's end): Windows 2000 keeps a current provider changed during the call, ends
  the call with the provider's answer, and the next call reaches the provider again, as on XP; the
  two states alternate, and the provider puts the lookup's own state back before its lookup ends.
  (Not XP's: an NS_ALL lookup in which NLA is not the last provider and the notification was asked
  for before the providers after it were done.)
* `modules/exsvchost/exsvchost_nla.c`: the service, in ExSvcHost (`ExsStartNetworkLocationAwareness`,
  `ExsStopNetworkLocationAwareness`): XP's ports, messages, sections, work items and notifications.
  The provider starts ExSvcHost when the port cannot be reached, as XP's starts "Nla".
* `include/exnla.h`: the protocol the two halves share -- XP's.
* The installer registers the provider in Winsock's catalog as Windows XP has it
  (`modules/exsetupgui/exnlareg.c`: WSCInstallNameSpace, XP's display name, GUID and name space;
  LibraryPath %SystemRoot%\System32\ExWsock.dll) and creates the all-users friendly names key, unless
  the machine has them; the install record keeps what it did and the uninstall removes it (the
  provider with WSCUnInstallNameSpace, the all-users key when ExWrapper created it, the uninstalling
  user's key when it holds no name). The setup log says "Windows XP Network Location Awareness (NLA)", in the
  Windows language (15 languages).

Where it differs from Windows XP:
* Windows XP's DHCP client and Wireless Zero Configuration send the service a datagram on
  \NLAPrivatePort for every address change; Windows 2000's know nothing of NLA. The service asks the
  IP driver for every address change itself (NotifyAddrChange) and handles each one as XP handles
  that datagram.
* The ICS beacon (CLSID_InternetConnectionBeaconService) is Windows XP's; Windows 2000 registers none,
  so no network gets an NLA_ICS blob -- what XP does when its beacon is not there.
* XP's public requests run on pool threads, and the user-key notification one of them arms ends with
  its thread (it then fired once for nothing); they run on the pool's persistent thread here.
* Where XP's code has a defect that can only hurt, the correct thing is done and said at the place:
  the provider's infinite re-read when the user's key is written during the read, its unterminated
  copy of a lookup's service instance name, a two-byte write past the result buffer, a call counter
  left raised, a read past the previous enumeration's user names; the service's lock left held on one
  path, handles it duplicated and never closed, a non-REG_SZ friendly name taken for a name, only
  the last DNS server of an adapter asked.

**Found by acceptance run #59: ws2_32 checks its own exports.** The first version had the augmented
ws2_32 repoint WSALookupServiceNextW / A at ExWsock to take XP's step there. In run #59 every
program's WSAStartup failed (ADDRINFO, CONNECTEX, TCPTABLE, NLATEST: "wsastartup"): WSAStartup --
Windows 2000's and XP's alike -- first calls CheckForHookersOrChainers, which asks GetProcAddress for
106 of ws2_32's own exports (accept ... the WSALookupService functions ... WSCWriteNameSpaceOrder; XP
adds its new ones) and answers WSASYSNOTREADY when one of them is not the function ws2_32 compiled
in. Nothing of ws2_32's own may be forwarded, so the step moved into the provider (above), and
`tools/augment_sysrepl_office.py` now refuses to forward or redirect any of those 106 exports
(SELF_CHECKED_EXPORTS) and rebuilds a ws2_32.dll an earlier build left with such a forwarder from the
pristine copy -- with its complete list of XP's functions (getaddrinfo, freeaddrinfo, getnameinfo,
WSANSPIoctl and the Unicode forms, ordinals 501..507 as before: the recipe's ws2_32 block is again
the one of step 8).

**Found by acceptance run #60: Windows 2000 sends no reply through a waitable port.** With WSAStartup
working again, NLATEST stopped at its first lookup that reached the service: WSALookupServiceBegin
waited for ever. Minidumps of both processes, taken in the lab while it waited (ExDbghelp's
MiniDumpWriteDump; the stacks read against the build's map file), showed the program in
NtRequestWaitReplyPort waiting for the answer to its first request, and the service idle: it had
received the request and answered it with NtReplyPort on \NLAPublicPort, as XP's service does. Windows
2000's NtReplyPort takes only an ordinary port: a port made by NtCreateWaitablePort is refused with
STATUS_OBJECT_TYPE_MISMATCH, where Windows XP takes both. `test/lpcwaitprobe.c` (LPCWAIT.EXE, a lab
probe) shows each step on Windows 2000: the thread pool's wait on a waitable port fires for a connection
request and for a request (and now and then with nothing to take, which NtReplyWaitReceivePortEx with a
zero timeout answers with STATUS_TIMEOUT), the receive takes either message, NtAcceptConnectPort works,
NtReplyPort on the waitable port fails; work items queued with every flag run. The service now answers
every request through the connection's own communication port -- the server's end of that very
connection, an ordinary port -- which carries the same reply on every Windows version
(`NlaReplyPort` in exsvchost_nla.c).

**Found by acceptance run #61: the job guardian's OVERLAPPED offset (step 7's code).** Run #61 passed
NLATEST (102 of 102) and everything else, but JOBCLOSE failed 14 of its 16 checks: every request to
ExSvcHost's job guardian ended with ERROR_PIPE_NOT_CONNECTED -- the service accepted each connection
and dropped it -- in that one boot. The same machine booted again passed, as did sixty service
restarts in a row and runs #57 to #60, and nothing in the service burnt the processor (the later tests
and Office's start-up times were those of earlier runs). A trace of every close in the guest -- a
breakpoint on ntdll's NtClose over QEMU's gdb stub, about 53,000 closes through boot, logon, JOBCLOSE,
NLATEST and a service restart -- found no close of a handle not owned, so nothing had closed a handle
under the guardian. The cause was in the guardian's pipe thread: its OVERLAPPED got an event and
nothing else, so Offset and OffsetHigh held what the thread's start had left on its stack -- the
DLL_THREAD_ATTACH calls of the DLLs loaded at that moment, which differ from boot to boot with the
order of the service's threads and its DLL loads (the NLA service, started right after the guardian,
loads ws2_32, iphlpapi and dnsapi and some forty DLLs with them). ConnectNamedPipe takes no offset;
ReadFile and WriteFile hand it to NtReadFile / NtWriteFile, which refuse a negative one with
ERROR_INVALID_PARAMETER before the pipe file system sees the request (Win32: for a device that does not
seek, Offset and OffsetHigh "must be zero"). `test/pipeoffsetprobe.c` (PIPEOFS.EXE, a lab probe) shows
it on Windows 2000 and Windows XP SP3 alike: an overlapped read or write on a named pipe with
OffsetHigh 0xFFFFFFFF or 0x80000000 fails at once with 87 (a write at FILE_WRITE_TO_END_OF_FILE
excepted); a positive offset is ignored. Writing 0xFFFFFFFF into OffsetHigh of the running guardian of
the run #61 package (over the gdb stub, at the top of the pipe thread's loop) and nothing else gives
run #61's JOBCLOSE output line for line: pass 2, fail 14, error 233. The pipe thread now makes its
OVERLAPPED ready before every operation -- status, byte count and offset zero, the event reset
(`ExsPrepareOverlapped`); every other OVERLAPPED in ExWrapper was already zeroed.

Two more things were put right on the way. When the service stopped, it closed its stop event while
the guardian's and the memory monitor's threads were still waiting on it: their next wait failed
instead of ending, and a failed wait looped until the process ended. The service now waits for those
threads (`ExsStopJobCloseGuardian`, `ExsStopMemoryConditionMonitor`) before it closes the event, and no
loop runs on after a failed wait (the monitor ends; the guardian's watch keeps watching by its poll,
sleeping between looks; a pipe instance that cannot listen is asked again after a pause). And ExKernel
sends a request again when the service dropped it before it reached the pipe (step 7, above), tested
in the lab against a stand-in guardian that drops the first client.

**Found on the way: RAS AutoDial and a name lookup without a class.** When a lookup for a service
instance name finds nothing, ws2_32 (Windows 2000's and XP's alike) asks RAS AutoDial with the query
(NSQUERY::LookupServiceNext -> WSAttemptAutodialName -> rasadhlp.dll), and rasadhlp.dll's
WSAttemptAutodialName compares the query's service class GUID without checking for none: a program
that looks a name up with lpServiceClassId NULL and finds nothing crashes inside rasadhlp.dll -- on
Windows XP SP3 (the test's first version did) as on Windows 2000. Windows' own behaviour, kept; the
test gives the class (NLA's) whenever it looks a name up.

**Verified.** `test/nlatest.c` (NLATEST.EXE, in GOFFAES3 after CERTSHA2), every expectation Windows XP's
answer: the errors for wrong arguments and flags, Chromium's question, the listing with XP's sizes and
blobs, LUP_DEEP's connectivity, the parts asked for, a buffer too small, notifications by event, APC,
completion port and window message (pending, a second request refused, IMMEDIATELY, cancelled by
WSALookupServiceEnd), an all-users friendly name for a network that is not connected (added, listed
last, deleted), a user's (added with XP's double-counted size, renamed: changed; the last one deleted:
not reported, as XP), with a network card the connected network named and unnamed (changed, with and
without its friendly name), and a lookup that stays on the provider (asked before listing, asked again
while nothing changes, a later change reported without a second request). Windows XP SP3: 102 of 102
without a network card, 138 of 138 with one (an RTL8139 on QEMU's restricted user network: the network
"10.0.2.0", ad hoc, the Internet not reachable). Windows 2000 + ExWrapper, the run #60 machine with the
fixed service in place (lab): 102 of 102 and 138 of 138, every line the same as XP's. Upgrade
acceptance run #62 (the package with every fix above): NLATEST 102 of 102, JOBCLOSE 16 of 16, and every
other test as before -- AESPROV 20, FILECOPY 15, CRYPT32 26, FAULTREP 8, NLSINV 6, OLEAUTI8 6384 cases
the same, IPHLP 22, CONNECTEX 33, TCPTABLE 34, ADAPTADDR 19, ADDRINFO 22, XPLOOKUP 14, WMIFLAG 8,
CERTSHA2 103, RAWINPUT 25, CREDUI 21, STGOPT 25, XPNAMES 185, XPEXP 93, UXTHEME 69, D3D9 20, DEVMODE
27, ADSSD 32, MDUMP 29, VERSION 29 and 73 --, all 10 Office applications started, OFFDOC 38 of 38. The
uninstall check after it: "the machine is as Windows had it", Winsock's name space catalog and the
friendly names key compared with the reference machine's. In the lab, the fixed job guardian and
ExKernel on the run #61 machine: JOBCLOSE 16 of 16 twice, NLATEST 102 of 102, five service stops and
starts each followed by a guarded job. Steam on the run #62 machine (the lab CPU given SSE2, no network), "CREATE
NEW ACCOUNT" pressed: Steam's page says "Error Code: -106 -- Unable to connect to server. Server may be
offline or you may not be connected to the internet.", Windows XP's page (net::ERR_INTERNET_DISCONNECTED),
where the machines before step 9 showed -105; and the web helper's log has the lines Windows XP's has
(dns_config_service_win.cc and proxy_config_service_win.cc), the
`network_change_notifier_win.cc(170)] WSALookupServiceBegin failed with: 10108` of every run before
gone.

### Google Chrome 49 (the last Chrome for Windows XP) on Windows 2000 (2026-12-15)

GOAL (the user's): Chrome 49.0.2623.75 and Mypal 78.1.2 (SSE2 and SSE builds) work on
Windows 2000 + ExWrapper as on Windows XP -- Chrome with its sandbox on, no command-line flags.
Lab: the browser lab's two QEMU machines (Windows XP SP3 and Windows 2000 SP4 + Rollup 1 +
ExWrapper, Pentium III with SSE2, 1 GB), the same lab web site over HTTP and HTTPS
(`browsertest.lab`: pages for layout, scripts, workers, storage, downloads, media).

**Chrome's menus: Windows XP's class style CS_DROPSHADOW.** Chrome opened, browsed, and
crashed as soon as a menu (the main menu, a context menu, a submenu) was opened. Under LTRACE
and gdb the menu host registered its window class with `RegisterClassExW`, style
`CS_DROPSHADOW | CS_DBLCLKS` (0x00020008, class "Chrome_WidgetWin_2"), and got atom 0 with
ERROR_INVALID_PARAMETER: Windows 2000's user32 refuses the bit (its invalid-style mask is
0xF7FE0114, Windows XP's 0xF7FC0114), and Chrome's CHECK on the class atom ended the browser.
Windows XP's user32 and win32k (5.1.2600.5512, with their symbols) were reverse-engineered:
user32 only lets the bit through; win32k keeps it in the class and, in `xxxSendChangedMsgs`,
gives every top-level window of such a class a shadow while it is shown -- a "SysShadow"
layered window (WS_EX_LAYERED | WS_EX_TRANSPARENT | WS_EX_TOOLWINDOW, topmost with a topmost
owner) placed right under its owner, 5 pixels larger to the right and the bottom, whose alpha
image `GenerateWindowShadow` draws: the rounded-rectangle corner and edge tables for a plain
window (the values read from win32k's data), gray rings of the window's region for a region
window, mirrored for a right-to-left window; moved, resized, re-ordered and removed with the
owner, never for a child window, and only when the user's "Show shadows under menus" is on
(SPI_GETDROPSHADOW within SPI_GETUIEFFECTS -- both of which Windows 2000's user32 already
stores) and the display can blend (no palette display).
ExUser now does that (`modules/exuser/exuser_dropshadow.c`): the augmented user32 repoints
RegisterClass(Ex)W/A, UnregisterClassW/A, GetClassInfo(Ex)W/A, GetClassLongW/A and
SetClassLongW/A to ExUser (the originals at ordinal-only aliases 1109-1122); the class is
registered without the bit and recorded, the bit is reported back where XP reports it, and a
per-thread hook pair (an in-context WinEvent hook for EVENT_OBJECT_SHOW, a WH_CALLWNDPROC hook
for WM_WINDOWPOSCHANGED and WM_NCDESTROY) applies XP's shadow rules. Differences, as the file
header says: the record is per process (another process's GetClassLong does not see the bit),
and Windows 2000's own menus and common controls keep Windows 2000's look. `test/dropshadowtest.c`
(DROPSHAD.EXE): 23 of 23 on XP SP3 and on Windows 2000 -- registration in all four forms,
the refused styles, class-long round trips, the shadow's pixels against XP's (alpha edge
142,170,211,239,251,255 on Windows 2000 at 16 bits per pixel; XP 142,170,215,243,255,255),
click-through, move, resize, Z order, hide, destroy, topmost, right-to-left, small windows,
region windows, none for a child or a plain class or with the setting off. Chrome's menus open,
with XP's shadow when the setting is on (screenshots in the deliverables).

**Chrome's translucent windows: Windows XP's WS_EX_COMPOSITED.** Chrome 49 creates its bubbles
and pop-ups with the extended style WS_EX_COMPOSITED, which Windows 2000's user32 refuses in
CreateWindowEx (Chrome stopped on its CHECK that the window was created). Windows XP's rules
(reverse-engineered: user32's extended-style set 0x0A5F77FF, win32k's xxxCreateWindowEx,
xxxSetWindowStyle, SetParent) are in `modules/exuser/exuser_composited.c`; see its header for
what differs (Windows 2000 has no composited paint pass; Chrome turns these windows into
layered windows before it paints them, which Windows 2000 has). `test/compositedtest.c`
(COMPOSIT.EXE): 16 of 16 on XP SP3 and on Windows 2000.

**Chrome's crash handler: Windows XP's NtSuspendProcess / NtResumeProcess.** `chrome://crash`
showed "Aw, Snap!" on both systems, but on Windows 2000 the crash handler (Crashpad, a second
chrome.exe) died with an access violation at chrome.exe+0x2CA95: its ScopedProcessSuspend calls
`GetProcAddress(ntdll, "NtSuspendProcess")` and the result without a test; Windows 2000's ntdll
has no such export. Windows XP's services (ntoskrnl 5.1.2600.5512: PsSuspendProcess /
PsResumeProcess) take the handle with PROCESS_SUSPEND_RESUME, refuse an ending process with
STATUS_PROCESS_IS_TERMINATING, and suspend or resume every thread, ignoring each thread's own
result. ExNtdll's routines are now that (`modules/exntdll/exntdll_suspendprocess.c`, over
Windows 2000's own NtSuspendThread / NtResumeThread, the caller's own thread last), and the
augmented ntdll forwards NtSuspendProcess / NtResumeProcess / ZwSuspendProcess /
ZwResumeProcess to them (ordinals 1219-1222). `test/suspendprocesstest.c` (SUSPPROC.EXE): 10 of
10 on XP SP3 and on Windows 2000, the same statuses (0, 0xC0000022, 0xC0000024, 0xC0000008,
0xC000010A). The crash handler now stays alive.

**Done since (A8, A12): Crashpad's dumps.** Crashpad wrote no dump on Windows 2000. Its
ProcessReaderWin reads every process with NtQuerySystemInformation class 5 and sizes its buffer
from the length the kernel reports -- Windows XP reports what the answer needs, Windows 2000
reports 0 -- and its handle list comes from class 64, SystemExtendedHandleInformation, which
Windows 2000's kernel does not have. Both answers now come from ExNtos.sys through ntdll's
rerouted NtQuerySystemInformation; `chrome://crash` writes its dump on Windows 2000 as on XP.

**Done since (A13): process names.** Every process list (Task Manager, Toolhelp32's szExeFile,
what programs look for their own processes by) named a process by the first 15 characters of its
file name, each cut to its low byte: Steam's `steamwebhelper.exe` was `steamwebhelper.`, and a
program named in a non-Latin script showed other characters. ExNtos.sys gives Windows XP's
names -- the whole file name as the file system names it, in any script.

**Done since (A14): a process's image file name.** psapi's GetProcessImageFileNameW (Mypal 78's
xul.dll imports it) answered with a DOS path and GetProcessImageFileNameA did not exist: Windows
2000's kernel has no ProcessImageFileName (NtQueryInformationProcess class 27). ExNtos.sys now
answers class 27 with XP's `\Device\HarddiskVolume1\...` name through ntdll's rerouted
NtQueryInformationProcess, and both psapi functions are XP's own over it.

**Compared since (2026-12-16): chrome://gpu, Mypal's about:support, the end of a session.** On the
two lab machines (the same virtual hardware) chrome://gpu shows the same page -- every feature
software-only, the GPU process unable to boot, the same blocklist entries and workarounds, the
same adapter (VENDOR 0x1013, DEVICE 0x00b8) -- but for the display driver's own version and date
(each system's own Cirrus driver); Mypal's about:support text is the same but for the OS version,
the display driver, the sound device the machine has and cache sizes. Chrome ends its session as on
XP when Windows is shut down from the Start menu (it opens without "Restore pages?"); the power
button is the one difference (A15).

**Done since (A9, A11):**
- `IsProcessorFeaturePresent(PF_XMMI64_INSTRUCTIONS_AVAILABLE)` (SSE2) was FALSE on Windows 2000
  on an SSE2 processor: Windows XP's KiInitializeKernel sets SharedUserData's
  ProcessorFeatures[10] from CPUID (FXSR and SSE2), Windows 2000's never does. Programs built
  with Visual C++ 2015 and later choose their SSE2 code paths from it. ExWrapper's kernel driver
  ExNtos.sys now sets it by XP's rule at boot (A9).
- A satisfied wait for all of several objects answers as on Windows XP, WAIT_OBJECT_0 /
  WAIT_ABANDONED_0, never the index Windows 2000's kernel adds once the waiter blocked (A11).

### Supermium 150 (Chromium 150 for Windows XP) on Windows 2000: no crash, and memory as on XP (2026-12-16)

GOAL (the user's): Supermium 150.0 (32-bit), a Chromium 150 build for Windows XP, runs on
Windows 2000 + ExWrapper as on Windows XP -- it used to close within a minute of use.
Lab: the browser lab's two QEMU machines (Windows XP SP3; Windows 2000 SP4 + Rollup 1 +
ExWrapper), 1 GB each, processor model Penryn (Supermium's code needs SSE3/SSSE3, which the
lab's earlier Pentium III model lacked), the lab web site over HTTPS. Three causes, found in
turn with LTRACE, gdb and the processes' memory maps, each fixed at its root; a fourth layout
problem, found on the way, affected every Windows program.

**1. An access violation 14 seconds after start: Windows XP's stack walk (ExNtdll).** Chromium
takes stack traces all the time (base::debug::StackTrace, the allocator's and the task runners'
traces) through kernel32's CaptureStackBackTrace. ExWrapper's old RtlCaptureStackBackTrace
followed the frame-pointer chain wherever it led, and the first trace through code built
without frame pointers read 0xBAADF011 and faulted. Windows XP's RtlWalkFrameChain (ntdll
5.1.2600.5512 with its symbols) follows a frame only while it lies on the thread's own stack,
above the previous one, and stores a return address only when it lies inside a loaded module
(a bit per megabyte the loader sets for every module it maps). ExNtdll now has XP's
RtlCaptureStackBackTrace and RtlWalkFrameChain (`modules/exntdll/exntdll_stacktrace.c`; the
megabytes are marked from the loader's own module list, or from the memory map while another
thread holds the loader lock), and the augmented ntdll repoints both of its own names to them
(the originals at ordinal-only aliases 1300-1301): Windows 2000's ntdll writes the hash
through a NULL BackTraceHash, which most callers pass. `test/stacktracetest.c` (STACKBT.EXE):
11 of 11 on XP SP3 (its own ntdll) and on Windows 2000; `test/host/exntdll_stacktrace_hosttest.py`
runs XP's ntdll and ExNtdll side by side in the emulator over generated stacks (broken chains,
return addresses outside every module, modules loaded late, the loader lock held): 24,495
checks, 0 failures (and about 122,000 per seed over eight more seeds).

**2. An illegal-instruction trap 22 seconds after start: Windows XP's SDDL SID strings
(ExAdvapi).** Supermium converts the SID string "WD" (Everyone) with ConvertStringSidToSidW to
grant access to a folder at start-up, and stops on its check that the conversion worked (ud2 at
chrome.dll+0x9417D4). Windows 2000's ConvertStringSidToSidW knows the numeric form only and
answers ERROR_INVALID_SID for every two-letter string. Windows XP's (advapi32 5.1.2600.5512
with its symbols) looks the string up in the SDDL SID table -- 38 entries, the domain-relative
ones from LSA's primary and account domains, SA and EA from the forest root over LDAP -- after
the numeric parse. ExAdvapi now has XP's ConvertStringSidToSidW / A
(`modules/exadvapi/exadvapi_sidstring.c`; the numeric form stays Windows 2000's own parser,
whose answers are XP's, through the original kept at ordinal-only alias 1150), and the
augmented advapi32 repoints both names. `test/sidstringtest.c` (SIDSTR.EXE): 91 of 91 on XP
SP3 and on Windows 2000 (57 of 91 before) -- every alias, the case rules, the domain-relative
entries in and out of a domain, the refused strings, the numeric quirks, the A form, four
threads at once.

**3. The machine out of memory within a minute: where ExWrapper's modules load.** With the two
crashes gone Supermium ran, but Windows 2000 became unusable within a minute: 20 MB of physical
memory free, 1.2 GB committed, Chromium's memory-pressure monitor at CRITICAL ("Discarding
multiple pages" every 5 seconds), and every chrome.exe process at about 220 MB of private memory
-- on XP the same session used 14 to 40 MB per process. A memory map of the processes (a lab
tool listing each allocation and its mapped file) showed why: chrome.dll, 221 MB long and linked
for 0x1A000000, was loaded at 0x01D50000 in every process, because ExWrapper's modules sat at
0x10000000 to 0x30000000 -- inside its range. A DLL that cannot load at its own address is
relocated, and every page the loader fixes up becomes a private copy in that process: chrome.dll's
whole code, once per process. The same overlap moved Steam's libcef, Chrome 49's chrome_child and
Office's own DLLs linked at 0x10000000. Every ExWrapper module now has a 256 KB slot in one block
at 0x5C000000 to 0x5D000000 (`build/build.sh`, "WHERE THE MODULES LIVE IN A PROCESS"), clear of
what applications ask for; `tools/check_module_slots.py` holds every build and package to it.
After the upgrade: Supermium's processes 17 to 52 MB each, 172 MB in all (XP 178 MB); 741 MB of
physical memory free; the low-memory notification off; no "Discarding" lines.

**4. gdi32 relocated in every Windows program: where the augmented system DLLs sit.** Looking
for every relocated image in a process turned up one more, in every program, not only
Supermium: gdi32. The installer's augmentation appends the new export section to each system
DLL, and on Windows 2000 SP4 + Rollup 1 gdi32 (linked at 0x77F40000, 0x3F000 bytes) became
0x41000 bytes long -- one page into ntdll, linked at 0x77F80000. ntdll is always mapped first, so
gdi32 was relocated in every process that loads it (the image-base test found it at 0x002F0000,
its fixed-up pages private copies). The installer now keeps each augmented DLL out of the other
system DLLs' way (`modules/exsetupgui/exwrapsetup.c`, Section 10d, step 1b): it reads the
preferred range of every DLL in the system directory from its header -- on the machine, so every
language and update level is measured, nothing assumed -- and a staged DLL whose additions reach
another's range is moved to the nearest free place in the system DLLs' area
(`exaugment.c`: ExAugmentChooseBase, then ExAugmentRebase, which applies the image's own base
relocations as the loader would and sets ImageBase -- what Microsoft's build does when it places
its DLLs). ntdll, kernel32 and user32 are never moved (Windows keeps them at one address in every
process); when one of them collides, the DLL in its way moves instead, when the installer writes
it. A range two of Windows' own DLLs already shared is left as Windows laid it out. On the lab
machine: "GDI32.DLL: moved -- its additions reached the range of NTDLL.DLL; from 0x77F40000 to
0x77F30000"; Windows starts, and every program loads gdi32 at its own address. The host suite
holds the placement to a model (1,500 random layouts) and the rebase to pefile's own relocation
of every augmented DLL at two new bases (byte-identical when moved back; refusals leave the
image untouched). `test/imagebasetest.c` (IMGBASE.EXE) loads the augmented system DLLs and the
modules XP functions forward to, and compares every loaded module's address with its file's
ImageBase: 63 of 63 on Windows 2000 (62 of 63 before -- gdi32), 36 of 36 on XP SP3. Upgrade
acceptance run #71 (its own Windows 2000 install with Office 2010): IMGBASE 63 of 63, STACKBT 11
of 11, SIDSTR 91 of 91, every earlier test as before, all 10 Office applications started, OFFDOC
38 of 38; the uninstall check after it clean (26 originals back, gdi32 among them at its own
address).

**Results.** Supermium starts, renders the lab pages (layout, columns, web fonts, images, canvas,
SVG, video, workers, WebSocket, storage), runs LTRACE sessions of four minutes and more with no
unhandled exception, and browses for well over the minute that used to end it: a session of more
than 50 minutes with five tabs open at once (the lab page, a long article in two columns with a
web font, text in fifteen scripts including Arabic, Hebrew, Thai, Devanagari and CJK, the media
page, a PDF in Chromium's own viewer) ended only when the browser was closed. The lab page's
failures are timeouts that XP's run shows too (the emulated processor is slow: requests leave the
page more than 30 seconds after it started). As on XP: the GPU process gives up on ANGLE in the
virtual machine and Chromium falls back to software drawing; the network service process
sometimes exits after about 37 seconds and is started again; the media page's four clips show
their first frame and report "0 of 4 played" on both systems (the virtual machines' sound
device); the first navigation after the machine starts takes the better part of a minute or more
on both.

**Left (deferred):** ~~a console window opens when Supermium is started with `--enable-logging`
from a command prompt~~ -- done since: Chromium's AttachConsole(ATTACH_PARENT_PROCESS) now joins the
command prompt's console as on XP (B14, ExConsrv). Windows 2000's
security-descriptor parser knows four SDDL SID strings fewer than XP's (LS, NS, RD, NO); no
program seen so far uses them in a security descriptor string.

### Mypal 78 media on Windows 2000: no deadlock -- the lab machine's processor; sound as on XP (2026-12-15)

SYMPTOM. The lab's media page (`media.html`: a WebM VP8/Vorbis and an MP4 H.264/AAC video,
an Ogg and an MP3 audio, all muted, judged after 10 seconds) reported nothing played on
Windows 2000 (v1 0.00, v2 0.00 to 1.5 s) where Windows XP played both videos (3.5 to 5 s);
both Mypal builds (SSE2 and SSE), with and without LTRACE. At LTRACE's time limit some media
threads waited for critical sections that no thread held -- the look of a lost wake-up.

WHAT WAS CHECKED, AND HOW.
- Windows 2000's critical sections (ntdll 5.0.2195.7006): RtlEnterCriticalSection,
  RtlpWaitForCriticalSection, RtlpUnWaitCriticalSection and the lazy creation of the lock event
  (an auto-reset event, NtCreateEvent + an interlocked install, the loser closing its own) read
  instruction by instruction: correct, and the same protocol as XP's (XP wakes with
  NtSetEventBoostPriority instead of NtSetEvent).
- LTRACE /locks (test/launchtrace.c, "Critical-section hand-off history"): the traced processes
  record their own contended waits, wake-ups and hand-offs, and every call any other code makes
  on a lock event (17 system calls watched at their ntdll stubs: waits, set/reset/clear/pulse,
  close, duplicate, I/O requests given the event). Over 7,578 and 11,117 contended operations of
  the busiest sections: no other code ever touched a lock event (0 calls), and every section
  "held by no thread" at the time limit was a hand-off in progress -- its last record a wake-up,
  the woken thread "ready" in the kernel, simply not yet given the processor.
- A whole-machine sampling profile (lab tool, through QEMU's gdbstub: 1,300 samples a minute of
  the current thread, privilege level, EIP and frame chain). Both machines were saturated by
  Mypal's media pipeline (XP: no idle sample at all). Busy time, Windows 2000 / Windows XP:
  user mode 61% / 66%; QEMU's TPR patch ROM ("kvmvapic": the APIC HAL's IRQL routines rewritten
  to an `out 0x7E` the emulator cannot remove under TCG) 20.5% / 21.6% on both; the system-call
  entry 9.5% + 3.0% (Windows 2000's `int 2Eh` to KiSystemService) against 2.4% (XP's SYSENTER).
  The user-mode work was the same on both (xul.dll, mozavcodec.dll, mozglue.dll in the same
  proportions; no ExWrapper module among the hot spots).
- A timeline page (`media2.html`, the same media, positions at 5 to 60 s): both systems play
  both videos and loop them, the audio elements end at 4.00 s with MEDIA_ERR_DECODE on both
  (neither lab machine has a sound device). With copies of the videos that have no audio track
  (`media3.html`) Windows 2000 started at least as fast as XP (at +10 s: 4.9 s played against
  1.9 s); with the audio tracks Windows 2000 started later (v2 at +10 s: 0.9 to 1.9 s against
  2.7 to 4.1 s on XP).

- With a sound device (both lab machines given QEMU's USB audio device; Windows 2000 and
  Windows XP install their own USB audio drivers by Plug and Play; AUDPROBE, a lab probe: one
  "USB Audio Device", the wave mapper opened in 172 ms on Windows 2000 and 78 ms on XP, one
  second of sound played to the byte on both): all four media of the timeline page play on both
  systems, the audio elements to their ends without an error. One muted MP3 element alone
  (`media4.html`): playback starts about 7 seconds after the page on both (7.2-8.3 s on Windows
  2000, 6.6-7.6 s on XP) and then runs at real time on both. Without a sound device XP's
  waveOutOpen took 3.2 s to fail (MMSYSERR_BADDEVICEID).

RESULT. No ExWrapper or Windows 2000 defect: media plays on Windows 2000 as on XP, with and
without a sound device. The 10-second verdict measured the emulated processor -- where Windows
2000's interrupt-gate system calls cost the emulator several times XP's SYSENTER (see A10), and
with sound the IRQL changes of the audio stack (QEMU's TPR patch, 32-36% of the busy time on
both, and on XP its kernel mixer's resampling, 18%) -- not a stall. With all four media at once
both systems fall behind real time in the lab, Windows 2000 more than XP.

### Direct3D 9 on Windows 2000: Windows XP's DirectX 9.0c core on Windows 2000's own kernel (ExGdi DdEntry1..56, ExVersion) (2026-12-14)

**Why.** PowerPoint 2010's graphics engine (GFX.DLL) calls Direct3D 9 through a delay-load with no
handler, so without `d3d9.dll` PowerPoint ends at start (0xC06D007E, then MSO's hang detector): the one
Office application of ten that did not start. On Windows XP SP2 and later the DirectX 9.0c core runtime
is part of Windows; on Windows 2000 it was a prerequisite the user had to install (the February 2010
redistributable). Now Windows XP SP3's own core runtime comes with ExWrapper, taken from the user's XP
SP3 media like ExWrapper's other XP files -- and Windows 2000's own kernel runs it.

**The road from Direct3D to the display driver.** On Windows XP, `d3d9.dll` and `d3d8.dll` call
`d3d8thk.dll` ("Direct3D kernel thunks"), whose OsThunkDd* / OsThunkD3d* functions pass straight to
gdi32's `DdEntry1..56`, each a four-instruction system call into win32k.sys (`mov eax, n; mov edx,
7FFE0300h; call [edx]; ret args`): Direct3DCreate9 -> OsThunkDdCreateDirectDrawObject -> DdEntry15 ->
NtGdiDdCreateDirectDrawObject -> the driver. Windows 2000's gdi32 exports none of the DdEntry names, so
XP's `d3d8thk.dll` cannot even load there.

**Windows 2000's kernel has every one of those services.** Its win32k.sys implements all 56 with the
same argument sizes -- DirectX 7's kernel interface, on which Microsoft's own DirectX 8.1 and 9.0c for
Windows 2000 ran (their `d3d8thk.dll` made the system calls itself). Windows 2000's gdi32 even holds a
system-call stub for each one (`mov eax, n; lea edx, [esp+4]; int 2Eh; ret args`), used by its own
DirectDraw HAL callbacks, but exports none. Only the numbers differ: Windows XP inserted two services
before the block, so each Windows 2000 number is XP's minus 2 (DdEntry1 = NtGdiD3dContextCreate, 0x102B
on Windows 2000; DdEntry56 = NtGdiDdWaitForVerticalBlank, 0x1062). The table was derived name by name:
Windows 2000 SP4's gdi32.dll with its symbol files (each stub's own name, `_NtGdiDdBlt@12`) against
Windows XP SP3's gdi32.dll and win32k symbols (each DdEntryN's service). Two details came out of it:
Windows 2000's win32k serves 0x103A (NtGdiDdCreateSurface) and 0x103B (NtGdiDdCreateD3DBuffer) with one
routine -- the two bodies were identical and its linker folded them -- and a first mapping by position
had DdEntry16 and 17 the wrong way round, which the stubs' own names corrected. Update Rollup 1's
win32k.sys (5.0.2195.7034) has SP4's 640 services, entry for entry.

**ExGdi: DdEntry1..56** (`modules/exgdi/exgdi_ddentry.c`). Each DdEntryN jumps to Windows 2000 gdi32's
own stub for the same service, with the stack as the caller built it: the stub hands the caller's
arguments to the kernel and returns straight to the caller with the kernel's answer. Nothing is
converted, emulated or answered by ExGdi -- the display driver, through Windows 2000's win32k, does the
work. Service numbers belong to a Windows build, so before the first call is passed on, the gdi32 loaded
in the process is checked once: (1) every one of the 56 services has a stub in gdi32's code with the
table's number and the table's argument bytes (its `ret n`); (2) fifteen gdi32 exports reach, as the
first stub they call, the service the table expects -- twelve of Windows 2000's own DirectDraw entry
points (GdiEntry1..15: GdiEntry11 = DdAttachSurface -> NtGdiDdAttachSurface 0x1033, ...) pin the
numbering inside the block, CreateRoundRectRgn / GdiConvertEnhMetaFile (0x1028 / 0x1029) and
DeleteColorSpace (0x1073) both sides of it. If anything differs -- a Windows 2000 build whose numbering
the table does not describe -- no DdEntry reaches the kernel: each returns 0, the kernel's own "failed"
(no DirectDraw object, DDHAL_DRIVER_NOTHANDLED), so Direct3D finds no DirectDraw driver instead of
calling an unknown service, and the reason goes to the debugger once. The check reads only gdi32's
code, so a thread that finds its result not yet published runs it itself and uses its own answer, and
the first thread to claim the table publishes it: no thread ever waits for another (a waiting thread of
higher priority could keep a preempted publisher from running on a single processor). ExGdi imports
kernel32 alone for it. The augmented gdi32.dll forwards DdEntry1..56 by name to ExGdi (`tools/augment_sysrepl_office.py`;
every original export, ordinal and byte of code unchanged; the recipe now names 23 system DLLs).
DdEntry0 (NtGdiDxgGenericThunk) is a Windows XP kernel service Windows 2000 does not have, and
`d3d8thk.dll` does not import it: not exported. GdiDrawStream (what XP's visual-style engine draws with)
is not needed: ExUxTheme never loads a visual style.

**The runtime: Windows XP SP3's own, from the user's media.** `tools/xp_system_payload.py` now also
expands D3D9.DL_, D3D8.DL_ and D3D8THK.DL_ from the XP SP3 CD: `d3d9.dll`, `d3d8.dll` and `d3d8thk.dll`
5.3.2600.5512, XP's DirectX 9.0c (4.09.00.0904) core -- never in git, never downloaded. The installer
puts them into system32 with the other XP system files (shared files: a newer copy kept, SharedDLLs
counted, removed at uninstall when no other program counts them -- and, since this round, only while
each is still the version ExWrapper counted, recorded as XpSysFileVersion<n>: a program that replaced
one without counting itself in SharedDLLs, as a DirectX redistributable would, made it its own), with
one rule of their own: a copy of
`d3d9.dll`, `d3d8.dll` or `d3d8thk.dll` that ExWrapper did not put there -- Microsoft's DirectX 8.1 or
9.0c redistributable, whose `d3d8thk.dll` makes the system calls itself -- is that program's runtime and
is left exactly as it is, with no reference and no record, whatever its version: XP's copies need
ExWrapper's gdi32 exports, and one left in place of the redistributable's after an uninstall would leave
that DirectX unable to load.

**XP's d3d9.dll was written for Windows 2000 too -- and decides by the version it is told.** Ghidra 10.4
with XP's own symbol file (d3d9.dll 5.3.2600.5512, lab only) finds three version tests:
* `SetVBSwapStatus`, called from `D3DDllMain` (GetVersionExA at 0x4FE526B4): on NT 5.0 it clears
  bVBSwapEnabled (0x4FF5D7D0, set by default) and, with a service pack, sets bVBSwapWorkaround
  (0x4FF62A8C); `CD3DDDIDX6::FlushStates` then leaves D3DHALDP2_SWAPVERTEXBUFFER out of the flags of
  its DrawPrimitives2 calls: the vertex-buffer swapping it asks Windows XP's kernel for is off on
  Windows 2000's;
* `_IsWhistler` (VerifyVersionInfoA, 5.1 or later, 0x4FDFE8E2) chooses Windows XP's paths in
  CBaseDevice::Init, CD3DDDIDX8::CD3DDDIDX8, CEnum::FillInCaps, CEnum::ValidateCreateDevice and
  D3D9QueryDirectDrawObject;
* `_IsFileDigitallySigned` (GetVersionExA, 0x4FE0AA19), for GetWHQLLevel.
`d3d8.dll` has the same SetVBSwapStatus and a VerifyVersionInfoA test of its own. In an ordinary program
on Windows 2000 they are told Windows 2000 (ExVersion: Windows 2000's own answer) and take the paths
they have for Windows 2000.

**The catch: Office's programs see Windows XP.** ExCompat's Office 2010 entries give every Office
program -- POWERPNT.EXE among them -- Windows XP SP3 through the version fields of its PEB, and ExVersion
answers every module of such a program that version. Inside PowerPoint, `d3d9.dll` would take Windows
XP's kernel paths on Windows 2000's kernel. **ExVersion now answers the Direct3D runtime the running
system's own version in a program given another one** (`exversion_answer.c`, `exversion_system.c`): a
module whose export directory names it `d3d9.dll` or `d3d8.dll` -- the name its linker gave it, whatever
the file is called -- gets the version of the system it actually runs on, with Windows XP's rules. That
version is read from what the running system itself keeps, never from the PEB: major and minor from the
shared user data the kernel fills (KUSER_SHARED_DATA), the build from the file version of the ntdll.dll
mapped in the process (its third part), the service pack from the DWORD the kernel reads at boot
(`HKLM\SYSTEM\CurrentControlSet\Control\Windows`, CSDVersion: major << 8 | minor; without such a DWORD,
no service pack), through ntdll's registry routines. It is read once per process and kept; a read that
fails for another reason than the value's absence is not kept, and that one call gets the program's
version. Nothing changes for a program not given another version, or for any other module of one (a
`d3d9x.dll` included). ExCompat's parser gained the two readers this needed, shared with ExVersion
(`exc_imageversion.c`: `ExcImageFixedVersion`, the whole VS_FIXEDFILEINFO version block, and
`ExcImageExportName`, the export directory's name, both read within the image as mapped).
Found on the way, by the host test on a machine without a service pack: ExVersion's GetVersionExW
wrote a given text over the one Windows 2000's function had copied from the PEB, so an empty text
(no service pack) over the program's "Service Pack 3" left "ervice Pack 3" behind its terminator.
Windows XP's RtlGetVersion writes only its text and terminator into the caller's buffer; ExVersion now
puts the caller's own bytes back first and writes the given text over those.

**Word's WordArt gallery took the same road.** Word 2010 ended ("Microsoft Word has encountered a
problem and needs to close") when a user picked a WordArt style. Checked on the run #47 machine
through Word's own interface (`harness/run-wordart-gallery-check.sh`: Alt, N, W and the gallery's
cells, a screenshot after each step): with ExWrapper's Direct3D 9 the gallery draws all thirty styles
-- reflections, glows, bevels -- and the plain, the reflection and the bevel-and-reflection styles
insert, take typed text and a 3-D perspective rotation from Text Effects, and Word closes cleanly;
with `d3d9.dll` renamed away on the same machine, Word ends as the gallery opens, its error report
naming kernel32.dll 5.0.2195.7006 at offset 0x0002BC3F -- RaiseException, from the failed
delay-load of d3d9.dll; with the file back, the gallery works again. GFX.DLL draws the gallery's
previews through Direct3D 9; WordArt made through Word's object model draws no previews and does
not take that road (the same script ran alike with and without `d3d9.dll`), so the acceptance
run's `OFFDOC.VBS` makes and checks WordArt (`Shapes.AddTextEffect`, a 3-D rotation, PDF, the
2010 and 97-2003 formats, read back) and PowerPoint's documents (.pptx, .ppt, PDF, both read back)
-- run #48: OFFDOC 38/38 -- while D3D9TEST.EXE and PowerPoint's start-up guard the Direct3D road,
and `harness/run-wordart-gallery-check.sh` repeats the gallery check (run #48's machine: the
gallery, three styles, a 3-D rotation, Word closed cleanly). Word 2010's newer text-effect interface, `Shape.TextFrame2`, answers 0x80004001
("The specified value is out of range.") for a text box's text -- on Windows XP SP3 with its own
Office 2010 exactly as on Windows 2000, checked call by call on both.

**Testing.**
* host: `test/host/exgdi_ddentry_hosttest.py` loads Windows XP SP3's gdi32.dll (relocated) and the
  augmented Windows 2000 gdi32.dll with the shipped ExGdi.dll into one emulator, with the kernel played
  at both doors (XP's KiFastSystemCall through [0x7FFE0300], Windows 2000's `int 2Eh`): each of the 56
  entries, twice, reaches the same kernel service by name with the same arguments -- through Windows
  2000 gdi32's own stub -- and comes back with the same answer, stack and callee-saved registers as
  XP's; gdi32 is checked once per process; a thread that loses the claim to publish the table answers
  at once from its own check, without waiting and without a second debugger line; six altered gdi32
  builds are refused (every DdEntry 0, nothing reaches the kernel). 2437 checks, 0 failures; the four
  mutants tried (DdEntry16 and 17 swapped, DdEntry26's argument bytes, a losing thread that reports
  too, a losing thread that takes the unpublished table) all caught. `test/host/exversion_hosttest.py`: the Direct3D rule --
  `d3d9.dll` and `D3D8.DLL` callers in a program given Windows XP SP3 get 5.0.2195 "Service Pack 4"
  (with a service pack 3, none, a value that is not a DWORD, a registry unreadable once and then
  readable), while `d3d9x.dll`, the program and every other module keep XP SP3's: 70,181 checks, 0
  failures; the previous ExVersion fails exactly the new cases. `test/host/imageversion_hosttest.py`:
  the fixed version block and the export name against pefile on every Windows XP SP3 and Windows 2000
  system32 image and 400 fuzzed images (ASan): 52 checks, 0 failures.
* target: `test/d3d9test.c` (D3D9TEST.EXE) walks the road on the installed system and takes every
  expectation from the machine itself (GDI's mode, the display device, ddraw's own object and caps):
  gdi32's DdEntry1..56 and the file that answers DdEntry15; the kernel's DirectDraw object made,
  queried and deleted through DdEntry15 / 41 / 20 and through `d3d8thk.dll`'s OsThunk functions;
  Direct3DCreate9 and Direct3DCreate8 -- adapters, identifier (PCI vendor and device), display mode,
  mode list, and the hardware device present exactly when the driver reported Direct3D to the kernel.
  Windows XP SP3 (the reference): 20/20. Windows 2000 + ExWrapper (upgrade acceptance runs #45 to
  #47, GOFFAES3): 20/20 -- DdEntry15 answered by ExGdi.dll through the augmented gdi32; the kernel
  makes the display's DirectDraw object, queries it and deletes it once, directly and through
  `d3d8thk.dll`; Direct3DCreate9 and Direct3DCreate8 find the adapter (PCI 1013:00B8, "Cirrus Logic
  5446 Compatible Graphics Adapter", driver vga.dll), its 800x600 mode among 20, and no hardware
  device (D3DERR_NOTAVAILABLE, as on Windows XP: the driver reports no Direct3D). The test VMs'
  Cirrus driver has DirectDraw hardware on Windows XP and none on Windows 2000
  (DDCAPS_NOHARDWARE), and Windows 2000's kernel still makes the object -- describing the display in
  GDI's bits per pixel, without a size -- which the test first did not expect (run #44: 17/20, the
  three kernel lines; the test now takes the expectation from ddraw.dll's own DirectDrawCreate).
  Neither test VM's display driver offers Direct3D, so on the target the road is walked up to the
  hardware device's absence: the Direct3D services themselves (NtGdiD3dContextCreate,
  NtGdiD3dDrawPrimitives2, ...) are entered there only by a driver that has them, and their
  plumbing -- every one of the 56 entries -- is held to Windows XP's by the host test.
  `test/versiontest.c` gained VERPRBD3.DLL (linked as `d3d9.dll` and renamed, so its export
  directory carries that name) and the running system read independently of ExVersion (the shared
  user data, ntdll.dll's version resource through the resource functions, CSDVersion through
  advapi32), with the shared verify unit as the oracle of Windows XP's verdicts for its numbers:
  Windows XP SP3 24/24; Windows 2000 + ExWrapper 29/29, and with the program given Windows XP SP3
  73/73 -- VERPRBD3.DLL, its DllMain included, is answered 5.0.2195 "Service Pack 4" (GetVersion
  0x08930005; "2000-sp4-or-later" TRUE, "xp-sp3-or-later" FALSE with ERROR_OLD_WIN_VERSION) while
  every other module of the program gets Windows XP SP3's. **PowerPoint starts** ("Presentation1 -
  Microsoft PowerPoint" in 4 to 5 seconds, its ribbon, slide pane and notes drawn): the start-up test
  10 of 10 for the first time (runs #44 to #47), every earlier on-target test unchanged, Office's
  documents 24/24.

### InfoPath reads a directory object's security descriptor: Windows XP's activeds #29 / #30 (ExAds) (2026-12-09)

**What was missing.** InfoPath (`IPEDITOR.DLL` 0x3B19E11A, `IPDESIGN.DLL`) delay-loads
`activeds.dll` ordinal 30, `SecurityDescriptorToBinarySD`: it reads a directory object's
`nTSecurityDescriptor`, converts it to binary and walks its DACL for Authenticated Users and
Everyone to decide whether a distribution list hides its members. Windows XP's activeds
(5.1.2600.5512) exports #29 `BinarySDToSecurityDescriptor` and #30; Windows 2000's (5.0.2195.6601)
neither -- the delay-load helper would raise 0xC06D007F and end InfoPath the first time it looks.

**Windows XP's code, reverse engineered.** Both exports are thin wrappers (0x77CC5020,
0x77CC5064): a 16-byte CCredentials from user name / password / flags, then the internal
conversion with fNTDS = TRUE, the Active Directory path, on which the credentials are never read.
* #30 -> ConvertSecurityDescriptorToSecDes (0x77CD58F6): `InitializeSecurityDescriptor` with the
  object's Revision; `SetSecurityDescriptorControl(0x3FC0, Control & 0x3FC0)`; owner and group
  (0x77CD4FDD / 0x77CD507B: none for an empty name, none but the defaulted flag when
  "defaulted"); the DACL (0x77CD57A8) present when there is a list or DaclDefaulted -- with
  DaclDefaulted and no list an EMPTY revision-2 ACL; the SACL (0x77CD584F) present when there is
  a list or SaclDefaulted; `MakeSelfRelativeSD` into AllocADsMem. An ACL (0x77CD542C): AceCount
  entries from the list's enumerator, each built (0x77CD5119: types 0..3 header + mask + SID,
  type 4 sized SID + 12 with the SID written from 0x18, types 5..8 header + mask + Flags + the
  GUIDs Flags announces + SID with AceSize 32 bytes larger -- both GUID texts converted with
  CLSIDFromString whatever Flags says --, any other type ERROR_INVALID_ACL; the SID from XP's
  private ACE interface {FD145DF2-...} when the object holds a valid one, else from the trustee
  name), an ACL of the list's AclRevision just big enough, filled by ten passes (0x77CD46FE: the
  explicit ACEs as audit, deny, deny-object, allow, allow-object, then the inherited ones the same
  way; alarm, compound and alarm-object ACEs end the pass with E_INVALIDARG).
* Trustee to SID (0x77CD4903): the whole name goes to `LookupAccountNameW`; its parts choose
  where -- this machine for no domain, BUILTIN and NT AUTHORITY; a controller of the machine's
  domain for "BUILTIN\<a group only domain controllers have>" (Account, Print, Backup and Server
  Operators, Pre-Windows 2000 Compatible Access); a controller of the named domain otherwise
  (`GetDomainDNSNameForDomain`, adsldpc) -- then, failing, the caller's server, the machine's own
  domain, a rediscovered controller after RPC_S_SERVER_UNAVAILABLE, and the text as a string SID
  (else ERROR_INVALID_SID). The built-in names come from activeds' string table, IDs 500000..500006
  -- user32 reads them as 41248..41254 (XP SP3's LoadStringW: `movzx eax, si`), where Windows
  2000's activeds has them too, in the machine's language.
* #29 -> ConvertSecDescriptorToVariant (0x77CD6889): owner and group named (0x77CD5FB6:
  `LookupAccountSidW` on the caller's server or a controller of the machine's domain, then this
  machine; "DOMAIN\name", the name alone for an empty domain, else the SID's text); each ACL
  (0x77CD6595) as an AccessControlList: every ACE's SID collected (none for a compound ACE:
  E_FAIL), all named in ONE `LsaLookupSids` (0x77CD5C65 opens the policy; the lookup's own answer
  is not looked at), each ACE an AccessControlEntry (0x77CD62D7) given AccessMask, AceFlags,
  AceType, Flags, the GUID texts, Trustee (the LSA's name, else the SID's text, else "Unknown
  Trustee"), then AclRevision and AceCount; the SecurityDescriptor given Owner, Group, Revision,
  Control, DiscretionaryAcl, SystemAcl.
Windows 2000's own #28 is not XP's (always revision 1, E_FAIL for an InitializeSecurityDescriptor
failure, a present NULL DACL -- everyone allowed -- where XP gives an empty one, the given ACE
order) nor is its #27 (each ACE named with its own `LookupAccountSidW`, no handling of a missing
owner or group), so ExAds implements XP's two in full.

**ExAds** (`modules/exads/`): `exads_tobinary.c` (#30's conversion), `exads_toobject.c` (#29's),
`exads_trustee.c` (names and SIDs), `exads.c` (the exports). It runs on ADSI's own classes
(Windows 2000's activeds registers SecurityDescriptor, AccessControlList, AccessControlEntry) and
uses adsldpc's memory and directory helpers, advapi32's security and LSA functions and msvcrt's
`_wcsicmp`, as XP's activeds does. The augmented activeds.dll forwards both names at XP's
ordinals (`forward 29 pin` / `forward 30 pin`); activeds.dll joins the augmented set (22 DLLs,
in the WFP catalog; the uninstaller restores it). Corrected XP defects, each marked in the code:
an enumeration shorter than AceCount (XP calls through an uninitialised pointer), the compound
ACE's 12-byte overrun, the double free after a failed MakeSelfRelativeSD, the domain-index
check one entry short, XP's 520-character count for 260-character name buffers -- none changes
an answer. One adaptation to Windows 2000's objects: its SecurityDescriptor refuses a NULL owner
(E_FAIL) and a NULL group (E_ADS_BAD_PARAMETER), keeping what it had, where XP's takes them; a
new object has neither and reads back NULL (a probe of Windows 2000's object), as XP's does after
the NULL put (XP's dumps: `owner=(null)`), so a missing owner or group is left unset. XP's AccessControlEntry objects also carry their SID
through the private interface, so XP's #30 can skip the name lookup for objects #29 made;
Windows 2000's objects do not, and ExAds looks the name up as Windows 2000's own #28 does --
the same SID for every name the system can resolve.

Validated:
* target: `test/adssdtest.c` (ADSSDT.EXE, GOFFAES3) -- 31 conversions, each reduced to a dump of
  the whole result (the SD's bytes, or every property of every object made), trustee names written
  as the well-known SIDs they name so the dumps hold in any language; their hashes recorded on
  Windows XP SP3 with its own activeds (`test/adssd_xp.h`: 32 of 32 there, the exports included).
  On Windows 2000 + ExWrapper the first form matched 26 of 31 -- the five SDs without an owner or
  a group differed (the object adaptation above) -- and the final one 31 of 31 (upgrade acceptance
  run #38; the uninstall check on that machine restores activeds.dll with the 21 other originals).

### Windows XP's error reporting for Office's ink analysis: faultrep.dll, ExNtdll's loader lock (2026-12-09)

**What was missing.** Office's ink analysis, `Common Files\Microsoft Shared\OFFICE14\IACOM2.DLL`,
imports `faultrep.dll!ReportFault` (and MSVCR90 through Side-by-Side), so on Windows 2000 it cannot
load at all: `faultrep.dll` is Windows XP's error reporting, in every XP's system32 and in no
Windows 2000. Checked against a Windows 2000 SP4 + Rollup 1 + Internet Explorer 6 SP1 system:
XP SP3's `faultrep.dll` (5.1.2600.5512) finds every import except three in ntdll --
`LdrLockLoaderLock`, `LdrUnlockLoaderLock`, `_vsnwprintf`; the two programs it starts, `dwwin.exe`
(10.0.5815.0, the report dialog) and `dumprep.exe` (5.1.2600.5512, queued and kernel reports),
find all of theirs (Internet Explorer 6 SP1's comctl32 and wininet included); none of the three
files is in Windows 2000's Windows File Protection list (`sfcfiles.dll`).

**Deployment.** Like `msvcp60.dll`, the three files are Microsoft's and come from the user's own XP
SP3 media: `tools/xp_system_payload.py` (now four files, each checked by its fixed file version --
a search for a "FileVersion" string matched program text in `faultrep.dll`, which names it) ->
`build/xp_system/` -> the package's `xpsys\` -> the installer (Section 10c), as shared files
(SharedDLLs; a same-or-newer copy kept; the uninstaller removes a file only when no other user
remains). While ExWrapper holds `faultrep.dll` the installer registers the event sources Windows
XP's `hivesys.inf` registers for it -- `Application\Application Error`, `Application\Application
Hang`, `System\System Error` under `SYSTEM\CurrentControlSet\Services\EventLog`, each with
`EventMessageFile` = `%SystemRoot%\System32\faultrep.dll` (REG_EXPAND_SZ, expanded by the Event
Viewer to the machine's own Windows folder) and `TypesSupported` = 7 -- so the reports
`faultrep.dll` writes to the event log are readable (Windows 2000 has none of these sources; XP
also names `xpsp2res.dll` for Application Error, which ExWrapper does not deploy). A source of that
name another program registered is left alone; those ExWrapper registered are recorded
(`XpEventSource<n>`) and the uninstaller removes them while they still are as written. The
`PCHealth\ErrorReporting` settings are not written: `faultrep.dll`'s built-in defaults
(`DoReport` 1, `ShowUI` 1, `AllOrNone` 1, `IncludeMicrosoftApps` 1, `IncludeWindowsApps` 1,
`IncludeKernelFaults` 1; its settings reader at 0x6945f880) are the very values XP's setup writes.

**LdrLockLoaderLock / LdrUnlockLoaderLock** (`modules/exntdll/exntdll_loaderlock.c`) are XP SP3's
(ntdll.dll 5.1.2600.5512: 0x7c912c43 and 0x7c912cf9, with their side paths), taking Windows 2000's
own loader lock -- the critical section `PEB->LoaderLock` points at, which Windows 2000's loader
holds around every load, unload and DllMain call: Disposition and Cookie zeroed first; unknown
flags `STATUS_INVALID_PARAMETER_1`, no Cookie `_3`, TRY_ONLY without a Disposition `_2`, in that
order, each raised with RtlRaiseStatus under RAISE_ON_ERRORS; nothing taken and success while
loader shutdown is in progress (ExNtdll's `RtlDllShutdownInProgress` flag, XP's
LdrpShutdownInProgress read at entry); RtlEnterCriticalSection, or RtlTryEnterCriticalSection with
Disposition 2 ("not acquired", success) when another thread holds the lock; the cookie
`(++count & 0xFFFF) | ((thread id & 0xFFF) << 16)`, the count process-wide. The unlock refuses a
cookie with reserved bits or another thread's bits (`_2`) and gives nothing back for a zero cookie.
One difference, in a path that does not occur: without RAISE_ON_ERRORS XP runs the
critical-section call in an exception frame and returns the code of an exception it raises (only a
corrupted lock or the critical-section timeout raise); ExNtdll lets such an exception travel to
the caller's handlers. The augmented ntdll forwards the two names and `_vsnwprintf` to ExNtdll
(`build/sysdlls.recipe`, ordinals 1194..1196 in the reference set; `tools/augment_sysrepl_office.py`
now lists ntdll's and urlmon's forwards, so the reference set is reproducible).

**_vsnwprintf, corrected.** Holding ExNtdll's `_vsnwprintf` to XP's (ntdll 0x7c96fc31, the C
runtime's own string-stream code) found defects a caller sees: a result exactly as long as the
buffer came back as -1 where the runtime writes it unterminated and returns its length; a NULL
buffer with no room returned -1 where XP measures; U+FFFF -- the wide end-of-file value, which the
runtime takes for a failed store -- did not end the output with -1; counts whose byte room
(`count * 2` in an int) is negative or wraps were not XP's. ExNtdll now keeps that arithmetic: each
character takes 2 bytes of room (the first that does not fit fails the output), the terminator is
written as two bytes taking 1 each whether the output failed or not, and 0x80000000 -- which the
first "less 2" wraps to 0x7FFFFFFE -- leaves room for 0x40000000 characters. Two differences remain,
neither in the string a caller gets: after a U+FFFF the rest of the output stays in the buffer
beyond the terminator (XP leaves those units untouched), and a NULL buffer with room only measures
(XP writes the terminator through the NULL pointer and faults).

**How it is verified (host).** `test/host/exntdll_loaderlock_hosttest.py` runs XP SP3's own ntdll.dll
and the shipped ExNtdll.dll (on the shipped ExCore.dll) side by side in the emulator: every flag
value, Disposition/Cookie presence, a free lock and one another thread holds (written into the
critical section as a real owner leaves it), thread ids with any low bits, loader shutdown,
acquisition counting, the unlock's cookie shapes -- both implementations taking the lock with
XP's own critical-section code, the raised statuses recorded -- and `_vsnwprintf` with every format
`faultrep.dll` uses at every buffer size around the result, the room arithmetic, NULL buffers and
U+FFFF: 2032 checks, 0 differences; nine deliberately broken builds are all caught. On the target,
`test/faultreptest.c` (phase B of the acceptance run, `FAULTREP:` lines) checks the installed path:
ntdll's three exports by name (and which module implements them), the loader-lock contract
(`test/loaderlock_checks.h`, shared with comptest check 100: also that the lock is
`PEB->LoaderLock` and a worker thread holding it makes TRY_ONLY answer "not acquired"),
`_vsnwprintf`'s known answers, `faultrep.dll` loading from the system folder with `ReportFault`, and
the event sources; `OFFCHECK` loads IACOM2.DLL the way COM does.

**What the target found: ntdll routines must not enter the loader.** Upgrade acceptance run #22
(2026-12-09) installed all of it -- `faultrep.dll` 5.1.2600.5512, `dwwin.exe`, `dumprep.exe` byte
for byte, the event sources, ntdll's three names forwarded to ExNtdll -- and IACOM2.DLL loads
(`OFFCHECK-IACOM2-LOAD-RC=0`); `faultreptest` passed 7 of 8 checks and failed one: while a worker
thread held the loader lock through `LdrLockLoaderLock`, the main thread's TRY_ONLY call did not
answer "not acquired" -- it **waited**. ExNtdll found `RtlTryEnterCriticalSection` through
`ExCoreGetNtRoutine`, which called GetProcAddress, and Windows 2000's `LdrpGetProcedureAddress`
(ntdll 5.0.2195.7006, 0x77f8d9c3) enters `PEB->LoaderLock` on every call unless the process is
still initializing (`LdrpInLdrInit`). Windows XP's ntdll routines never touch the loader lock, and
their callers rely on it: a TRY_ONLY call must not wait, and a thread that holds the loader lock (in
a DllMain) while it waits for another thread deadlocks when that thread's call into an ExWrapper
routine blocks on the loader lock. The cause was general -- every ExWrapper module resolves ntdll
routines through `ExCoreGetNtRoutine`, several on each call -- so the fix is general:
`ExCoreGetNtRoutine` no longer enters the loader. ExCore takes ntdll's base from the second entry
of `PEB->Ldr->InLoadOrderModuleList` (the loader lists the executable first and ntdll.dll second
from process start to process end and never removes either, so reading them needs no lock; the
entry's name is checked, GetModuleHandleA is the fallback) and looks each routine up in ntdll's
export directory by binary search of its sorted name table, as the loader's own import snapping
does; only a forwarder export (the augmented ntdll forwards a few names to ExWrapper's modules)
goes to GetProcAddress, whose target only the loader can resolve. `test/host/excore_ntroutine_hosttest.py`
runs the shipped ExCore.dll over a loader list laid out as Windows lays it out: all 1315 names of
XP SP3's ntdll and all 1196 of the augmented Windows 2000 ntdll (7 forwarders) resolve to their
export-table addresses with no loader call except one GetProcAddress per forwarder; absent names,
prefixes, extensions and other letter cases resolve to NULL without the loader; a list without ntdll
second, or without loader data, falls back to GetModuleHandleA (2534 checks; five broken builds
caught). ExNtdll's loader-lock functions also find their four routines once. `faultreptest` now
reports what the "held elsewhere" part saw when it fails.

**Minidumps.** The report `faultrep.dll` makes carries a minidump written through
`<system32>\dbghelp.dll`'s `MiniDumpWriteDump`, which Windows 2000's dbghelp.dll does not have: see
the next section, "Windows XP's minidump writer for error reports: ExDbghelp".

### Windows XP's minidump writer for error reports: ExDbghelp (2026-12-09)

**What was missing.** `faultrep.dll` (Windows XP's error reporting, which Office's ink analysis
imports) looks `MiniDumpWriteDump` up in `<system32>\dbghelp.dll` (GetProcAddress, 0x6945ae9b) and,
not finding it, sends its report without a minidump. Office 2010's own crash reporter,
`Common Files\Microsoft Shared\DW\DW20.EXE`, loads `dbghelp.dll` for `MiniDumpWriteDump` and
`MiniDumpReadDumpStream` and reports "Failed to get minidump". Windows 2000's dbghelp.dll
(5.0.2195.6613) has neither: the minidump arrived with Windows XP's dbghelp 5.1.

**What ExDbghelp is.** `modules/exdbghelp/` is Windows XP SP3's minidump writer and reader,
reverse engineered from dbghelp.dll 5.1.2600.5512 (Ghidra; the routine each piece comes from is
named in the code), and the augmented dbghelp.dll forwards both names to it (the recipe's
`forward 78 any MiniDumpWriteDump ExDbghelp.MiniDumpWriteDump`, ordinal 79 for the reader;
`tools/augment_sysrepl_office.py`). XP's `MiniDumpWriteDump` (0x59a8b9b0) builds three objects and
hands them to its generator (FUN_59a8b80a): a live-system provider, an output provider and an
allocator. XP's dbghelp carries one live-system provider per Windows version and picks the one
for builds 2195..2468 on Windows 2000 (vtable 0x59a63ed0): threads from a Toolhelp snapshot,
modules from psapi (`EnumProcessModules`, `GetModuleFileNameExW`, the "\??\" prefix removed), TEB,
PEB and handles through ntdll -- `exdbghelp_system.c` is that provider, method by method, with
XP's HRESULTs; the output provider writes at absolute offsets (SetFilePointer + WriteFile); the
allocator is the process heap. The generator is split by what it does: `exdbghelp_gather.c` (the
process model: threads opened and suspended with XP's access mask, full contexts, stack ranges
from ESP - 4 or from the stack limit when ESP lies outside the stack; modules identified from
their FILE when it can be mapped -- size, checksum, timestamp, CodeView and misc records under
0x2800 bytes -- else from the image in memory, with their long path and version resource; the
include/module/thread/memory callbacks; the scans that mark referenced modules and add memory
around stack values), `exdbghelp_memory.c` (XP's list of memory ranges: unreadable pages trimmed
at both ends with one-byte probes, a new range absorbing every range it overlaps or touches in
one pass and going to the end of the list, the stacks carved out again -- a split range keeps
its head and has its tail added again -- and XP's running total, which a trim never shrinks; the
instruction windows, data sections, PEB/TEB memory, private read/write memory), and
`exdbghelp_write.c` (XP's layout -- header, directory, system and misc information, exception,
thread list, module list, strings, "other" data, user streams, memory descriptors, memory data,
handle data, Memory64 last -- and every stream).

What XP's writer does that looks odd is kept, because readers of the file see it: the header's
CheckSum holds the writer's status bits (1 an allocation failed, 2 a module image could not be
read, 4 a thread or module failed, 8 a memory range was impossible); the directory has room for
7 streams (+1 exception, +1 per user stream, +1 handle data) and an empty stream leaves its slot
zero; PriorityClass and Priority are 0; the misc information's ProcessUserTime holds the KERNEL
time and ProcessKernelTime the user time; a module keeps its debug-record sizes when a callback
drops the records; the IncludeModule callback's answer is masked with the default flags plus
ModuleReferencedByMemory; MiniDumpWithFullMemory refuses memory a callback asks for
(E_INVALIDARG -- confirmed against XP's own DLL); a "File" handle gets no name (querying it can
block). Deliberate differences, each named where it is: a thread whose context or TEB cannot be
read is resumed (XP leaves it suspended for good), PE headers are parsed within what was read
(XP relies on an exception handler), at most 4096 modules are listed (XP's buffer), and the
system information's AMD extended-features field is 0 on other CPUs (XP's writer leaves it
uninitialised and writes whatever its stack held).

**How it is verified.** On the target, `test/minidumptest.c` (phase B of the acceptance run,
`MDUMP:` lines) parks a child process -- three waiting threads, known memory patterns, version.dll
and psapi.dll loaded, an exception record with addresses above 2 GB -- and dumps it with Windows
XP's own dbghelp.dll (XPDBGHL.DLL, test lab only) and through the system dbghelp.dll, for 26 cases:
every dump type, the combinations Office's and faultrep's reports use, the target's and the
caller's exception, user streams, callbacks that include, exclude, trim and add, an aborting
callback, an unknown type, a memory callback on a full-memory dump. The files must be identical
byte for byte except where two dumps cannot be: the header's TimeDateStamp, XP's uninitialised CPU
field, the clock in the shared user data page, the x87 last-instruction and last-operand pointers
in a thread's context (FLOATING_SAVE_AREA bytes 12..27: Windows 2000's GetThreadContext does not
return the same values twice for the child's main thread -- run #26 caught XP's own writer with
different values there in its two dumps of that parked thread, every other byte the same), and
memory the system changes underneath (a counter in a shared section changed between two
full-memory dumps; XP writes each dump again after ours, and a byte may differ only where ours
equals XP's second dump or XP's two dumps disagree). The
callback sequences must be the same, the failures the same HRESULTs; MiniDumpReadDumpStream must
answer as XP's for every stream type and a damaged header; a dump of the test process itself must
have the same streams, system information, modules and threads. Lab probe on Windows 2000 SP4 +
Rollup 1 + IE 6 SP1 (ExDbghelp loaded directly): all 26 cases as Windows XP's dbghelp (the 23 dumps
identical, the 3 refused calls failing alike).
Upgrade acceptance run #26 (installed through the installer): the system dbghelp.dll's two
functions are ExDbghelp's, 20 of the 23 dumps identical, the other three differing only in those x87
pointers; with the test naming and counting them, the same machine (a scratch copy of it) passes
29 of 29: every dump the same as XP's. And the real consumer: PowerPoint (which still
needs DirectX 9.0c) crashes at start, and Office's crash reporter, which in run #25 showed only
"... has encountered a problem and needs to close", now adds "We have created an error report
that you can send to help us improve Microsoft PowerPoint" -- DW20.EXE writes its report with
ExDbghelp's minidump (and, offline, cannot reach Microsoft's servers).
On the host, `test/host/exdbghelp_hosttest.py` runs the generator under AddressSanitizer and
UndefinedBehaviorSanitizer on a simulated Windows 2000 process and checks every dump against a
model of XP's rules written independently of the C code: all 2048 dump types with an exception
and user streams (and spreads with the target's exception, without, with callbacks: 3434 dumps),
every stream and every memory byte where XP's layout puts it; the range list by hand-written cases
and 400 random sequences; the callbacks' order and arguments; an exited thread skipped, threads
that cannot be opened or read failing the dump with every thread resumed; each single allocation
and each single file write failing in turn -- never a leak, a thread left suspended or a mapping
left open; the reader; the helpers (281 checks). Of 24 deliberately broken builds, 23 are caught;
the 24th removes XP's restart after a split range's tail is added again, which cannot change the
result: ranges in the list never touch (every addition absorbs all it touches), so the tail never
merges with anything and a restart finds nothing new.

### Office 2010: File > Help shows no product ID and no activation status -- Windows XP's invariant locale (ExNls) (2026-12-09)

**What was seen.** Word's File > Help showed "Product ID:" with nothing after it, and the
activation block that belongs above "About Microsoft Word" (the product's activation state, its
name, the applications it contains) was missing altogether -- on a machine where
`OSPP.VBS /dstatus` reports the licence correctly and the applications run without any licence
complaint.

**How it was found.** The product ID is the `DigitalPID2` of the edition's product key with the
`office-MPC` policy put in front (MSO.DLL FUN_3908ce7a), filled in by the licence object's refresh
FUN_39041e71. A probe making those same SPP calls on the target (`test/sppdigitalpid.c`) got the
`DigitalPID2` back, so SPP was not the problem. A gdb trace in Word (`FUN_3908ce7a` never ran) and
a dump of Word's licence objects at run time showed why: the per-SKU object's refresh had stopped
early -- its licence type read 2 ("Trial") although the licence is a KMS client's, its product ID
was empty and its "refreshed" fields had never been set. The refresh reads the policy
`office-LicenseType` as a string and turns it into a number with FUN_3908c986, which compares the
string with the ten names it knows ("Free", "Perpetual", "Trial", ..., "KMS", "MAK", ...) using
`CompareStringW(LOCALE_INVARIANT, NORM_IGNORECASE, ...)` and falls back to 2 ("Trial") when none
matches. A trace of every kernel32 locale call made with LCID 0x007F during Word's start showed it:

    CompareStringW(lcid=0x7f) from 0x3908c9ad flags=0x1 'Free' vs 'KMS'  -> 0, error 87
    CompareStringW(lcid=0x7f) from 0x3908c9ad flags=0x1 'Perpetual' vs 'KMS' -> 0, error 87 ...

Windows 2000 has no invariant locale: it arrived with Windows XP, and every Windows 2000 locale
function refuses LCID 0x007F with ERROR_INVALID_PARAMETER. So "KMS" never matched, the type became
"Trial", the refresh then required the `office-TrialType` policy a KMS licence does not have
(`FUN_3908cd24` returning SL_E_VALUE_NOT_FOUND with the type 2 is fatal there), and the refresh
gave up before the product ID and the activation status were read. The same trace showed MSO's
COM loader comparing in-process server paths with "mscoree.dll" through
`CompareStringA(LOCALE_INVARIANT, ...)` -- every such test failed too; a scan of the Office
binaries finds invariant comparisons in Outlook, Access, InfoPath, SharePoint Workspace and
OUTLMIME as well.

**What Windows XP does.** kernel32 5.1.2600.5512 special-cases exactly the value 0x007F in its
locale validation (`CompareStringW` and `GetLocaleInfoW` compare the LCID with 0x7F and take a hash
node built for it at start-up, `[0x7c88579c]`; any other spelling -- 0x047F, a sort ID -- stays an
invalid locale, and `ConvertDefaultLocale(0x7F)` is 0x047F). The invariant locale has its own data
in locale.nls ("Invariant Language (Invariant Country)", ".", ",", "MM/dd/yyyy", "HH:mm:ss", the
generic currency sign U+00A4, code page 1252, ...), English names, no era, the Gregorian calendar
only, and Windows' default sort table. `IsValidLocale(0x7F, LCID_SUPPORTED)` is TRUE and
`LCID_INSTALLED` is FALSE (XP's registry has no `Nls\Locale\0000007F`).

**The XP reference.** Rather than read all of that from code, a test program asks Windows XP
itself: `test/nlsinvarianttest.c` in its `dump` mode, run on the XP SP3 reference VM
(`vm/xpinstall/xpref.img`, a working copy of the OOBE master, the program delivered on a FAT disk),
recorded 2007 observations -- GetLocaleInfoW/A for every locale type with every flag and buffer
edge, IsValidLocale and neighbouring LCIDs, CompareString/LCMapString for 24 string pairs and 15
flag sets each (relative to English, 0x0409), GetStringTypeExW/GetStringTypeExA/GetStringTypeA
(relative to English too), number/currency/date/time formats with their flag rules,
GetCalendarInfoW/A, and all ten enumerations. That record is
`test/nlsinvariant_xp.h` (`tools/nlsinvariant_reference.py` turns a dump into it). Facts it
established: for every pair and flag set, sorting, case mapping and sort keys (byte for byte) are
the same for LOCALE_INVARIANT and English (United States); any explicit date/time picture gives
English's text ("gg" is empty for both); `EnumDateFormats` refuses DATE_USE_ALT_CALENDAR for the
invariant locale; `EnumCalendarInfo` gives nothing for the era types and the 13th month;
`LOCALE_RETURN_NUMBER` with LOCALE_FONTSIGNATURE is a plain signature copy (so 2 WCHARs give
ERROR_INSUFFICIENT_BUFFER); `DATE_LTRREADING`/`DATE_RTLREADING` put U+200E/U+200F before each
element.

**The implementation: ExNls.dll (`modules/exnls/`).** The augmented kernel32 redirects 30 locale
functions -- CompareString, LCMapString, GetLocaleInfo, IsValidLocale, GetStringTypeEx,
GetNumberFormat, GetCurrencyFormat, GetDateFormat, GetTimeFormat, GetCalendarInfo,
EnumDateFormats(Ex), EnumTimeFormats, EnumCalendarInfo(Ex), W and A, and GetStringTypeA -- to ExNls
and keeps every original at an ordinal-only alias (1102..1131, after CopyFileExW/A's 1100/1101;
GetStringTypeExW, added after acceptance run #24, is the last, 1131;
`tools/augment_sysrepl_office.py`, recipe regenerated). Any locale but 0x007F goes to the original
untouched. For the invariant locale:
  * sorting, case mapping and character types go to the original as English (0x0409): the default
    table with no exceptions, Windows 2000's own (`exnls_sorting.c`), every other argument --
    LCMapString's flags included -- exactly as the caller gave it (see "Linguistic casing and
    character types" below);
  * locale and calendar information come from Windows XP's own invariant data
    (`exnls_invariant_data.c`) with XP's buffer and flag contract (`exnls_localeinfo.c`); the
    ANSI forms convert with code page 1252 (CP_ACP with LOCALE_USE_CP_ACP);
    `CAL_ITWODIGITYEARMAX` is the user's two-digit-year setting, kept per calendar, read through
    the original; `IsValidLocale(LCID_INSTALLED)` reads `Nls\Locale\0000007F` and the language
    group exactly as XP does (through ntdll -- see below);
  * formatting checks XP's flag rules, gives the invariant locale's own format when the caller
    gave none, and has the original format it as English with that explicit format
    (`exnls_formats.c`); the ANSI forms convert in and out as XP's do;
  * the enumerations call the procedure with the invariant locale's one format of each kind
    (`exnls_enum.c`).

**Why a module of its own.** user32.dll and gdi32.dll import these functions, and csrss.exe loads
both at boot (winsrv.dll imports user32, gdi32 and kernel32): with the timestamp bump that
invalidates stale bindings, the module behind these forwarders is loaded into csrss.exe, winlogon
and lsass as well as every program. ExKernel imports advapi32, which csrss never loads; ExNls
imports kernel32 alone (it reaches ntdll's NtOpenKey/NtQueryValueKey/NtClose through
GetProcAddress for IsValidLocale), never imports a function kernel32 forwards back to it, and
does nothing in DllMain but look up the 30 originals (a call that arrives before its DllMain does
the lookup itself). A forwarder that leads back into ExNls (a kernel32 without the aliases) is
recognised through `__ImageBase` and never called.

**Linguistic casing and character types: what acceptance run #24 taught.** The first version
removed `LCMAP_LINGUISTIC_CASING` from invariant requests, on the theory that Windows 2000 refuses
the flag and that it changes nothing for a locale without casing exceptions. Run #24's on-target
test disproved both: `LCMapStringW(0x7F, LCMAP_LINGUISTIC_CASING | LCMAP_UPPERCASE)` answered
with the file system casing where XP's record has the linguistic one. The question was then
settled by measurement, not reading: a probe recorded, for every BMP code unit, both casings
(`LCMAP_UPPERCASE`/`LOWERCASE` with and without `LCMAP_LINGUISTIC_CASING`) in eleven locales
(English, French, Greek, Russian, Lithuanian, Japanese, Chinese, Turkish, both Azeris, and the
invariant locale on XP) plus the flag rules, on Windows XP SP3 and on Windows 2000 SP4. Results:
  * the file system casing is the same on both systems and in every locale, Turkish included
    (1309 BMP characters, no differences);
  * linguistic casing differs from it in 17 characters for every locale (U+0130 -> i, U+0131 -> I,
    the title-case digraphs U+01C5/01C8/01CB/01F2, the Greek symbol letters U+0390/03B0/03D0-03D6/
    03F0/03F1), and Turkish and Azeri (Latin) add i -> U+0130 and I -> U+0131; XP's invariant
    locale is English here (no Turkic i);
  * **Windows 2000 implements `LCMAP_LINGUISTIC_CASING` natively, with XP's results for every
    locale and XP's flag rules** (alone, or with both UPPER and LOWER, it is ERROR_INVALID_FLAGS).
So ExNls hands the flags to Windows 2000 untouched: an invariant request is answered as an English
one, which is exactly XP's answer. The same run showed that Windows 2000's character-type tables
differ from XP's for every locale (no C1_DEFINED bit, a few C2/C3 values) -- a property of the
system, not of the invariant locale -- so the on-target test now compares the invariant locale's
character types with English's on the machine under test, as it already did for sorting; and
that Windows 2000's `GetStringTypeExW`, unlike `GetStringTypeW`, validates its locale and refused
0x007F, so GetStringTypeExW joined the redirected functions (alias 1131).

**Verification.** On the host, `test/host/exnls_hosttest.py` (1930 checks, ASan/UBSan/LSan):
every answer ExNls gives from its own data equals XP's record value for value; what it hands
Windows 2000 for each invariant request (LCMapString's flags reach it unchanged, linguistic casing
included); pass-through of every other locale (arguments, result, last error) for all 30
functions; the three resolution paths and the lazy one; the registry path of LCID_INSTALLED; no
leak. 33 mutants of the module, all killed by the checks. On the target, `nlsinvarianttest.exe`
(NLSINVT.EXE in the acceptance run) checks all 2007 observations against XP's record.

**Result (upgrade acceptance run #24).** With ExNls, Word's File > Help shows the activation block
-- "Product Activation Required", the product (Microsoft Office Professional Plus 2010) and the
applications it contains, "Change Product Key" -- and "Product ID: 02260-018-0000106-48511" under
"About Microsoft Word"; the machine boots with ExNls loaded in csrss, winlogon and lsass, and the
other on-target tests are unchanged. Upgrade acceptance run #25, with GetStringTypeExW redirected
and LCMapString's flags passed through: `NLSINVT.EXE` passes all six groups -- all 2007 of XP's
answers (locale information 971, validity 34, sorting 640, character types 9, formats 119,
calendars 234) -- and AESPROV 20/20, FILECOPY 15/15, CRYPT32 26/26, FAULTREP 8/8, OLEI8 6384/6384,
`/dstatus` OOB_GRACE 0x4004F00C, 9 of 10 applications start (PowerPoint waits for DirectX 9.0c).

### Windows File Protection: the catalog must name the operating system (OSAttr) (2026-12-08)

The augmented system DLLs survive WFP through ExWrapper's own signed catalog (see the WFP
sections below). Extending the set again (Office's kernel32/shell32 forwarders) showed why
a correctly signed catalog could still lose: WFP (sfc.dll in winlogon) verifies a changed
protected file with `WinVerifyTrust` under `DRIVER_ACTION_VERIFY` -- the driver-signing
policy, not Authenticode's generic one -- and its final policy,
`wintrust!DriverFinalPolicy`, accepts a catalog member only when the catalog (or the
member) carries an **`OSAttr` attribute naming the running Windows** -- `2:5.0` = platform 2
(NT), version 5.0, as winlogon's `GetVersionEx` reports it. Without it the verdict is
ERROR_APP_WRONG_OS (0x47F) and WFP restores the stock file (event 64001). Every Microsoft
catalog of the era carries it as a catalog attribute (SP4.CAT, sp5.cat: `OSAttr` "2:5.0",
flags 0x10010001), and `build/make_catalog.py` now writes the same; its `--check` mode keeps
the installer's embedded catalog in step with the package (`build-setup.sh`). A generic
Authenticode check (`catverify`, WINTRUST_ACTION_GENERIC_VERIFY_V2) ignores OSAttr, which
is why it had passed.

### Office 2010 SPP: `OSPP.VBS /dstatus` — Windows XP's WMI utility classes (wbem\wmiutils.dll) (2026-12-08)

**Symptom.** With Office installed, `OSPP.VBS /dstatus` failed: every query of the
`OfficeSoftwareProtection*` classes came back 0x80041013 (`WBEM_E_PROVIDER_LOAD_FAILURE`), and
wbemcore.log read *"Provider OSppProvider returned failure from call to initialize, error code
0x80040154"* (class not registered).

**Root cause.** `OSPPWMI.DLL` (hosted in winmgmt) is written for XP's WMI: its
`IWbemProviderInit::Initialize` caches the class factory of `CLSID_WbemDefPath`
{cf4cc405-e2c5-4ddd-b3ce-5e7582d8c9fa} (the WMI object path parser) and its `ExecQueryAsync`
creates `CLSID_WbemQuery` {eac8a024-21e2-4523-ad73-a71a0aa2f56a} and calls
`IWbemQuery::Parse` + `GetAnalysis(WMIQ_ANALYSIS_RPN_SEQUENCE)` on every query. XP serves both
from `%SystemRoot%\system32\wbem\wmiutils.dll`, which Windows 2000 does not have (its WMI
only has `CLSID_WbemStatusCodeText`, in wbemcomn.dll).

**Fix (from the foundation): `modules/exwmiutils` — wmiutils.dll for Windows 2000.** Both
classes reimplemented from XP SP3's wmiutils.dll 5.1.2600.5512 (reverse-engineered with the
decompiler, the disassembly of every questionable branch, and XP's DLL run on the Windows 2000
VM), as a freestanding in-process COM server that imports only stock Windows 2000 functions
(kernel32, advapi32, ole32, oleaut32 -- no ExCore, so it works before the restart too):

* `exwmiutils_path.c` — `IWbemPath` (all 29 methods: the path grammar with XP's three
  `SetText` modes and their quirks, the server/namespace/scope/class setters, the text forms,
  `GetInfo`'s bits, the relative/local/same-class tests) and `IWbemPathKeyList` (keys of every
  CIM type, `SetKey`/`SetKey2` with XP's VARIANT conversions, the singleton, the text forms);
  objects aggregate the free-threaded marshaler, like XP's.
* `exwmiutils_query.c` — `IWbemQuery`: XP's WQL lexer (decoded from its genlex table) and
  recursive-descent grammar (SELECT with ALL/DISTINCT, columns, COUNT, UPPER/LOWER, FROM a
  class, a class list, a join or a `[namespace]` scope, WHERE with AND/OR/NOT, every comparison
  operator, IS [NOT] NULL, [NOT] LIKE / BETWEEN / IN (constant list or subselect), ISA,
  DATEPART/ISNULL, GROUP BY / HAVING, ORDER BY; DELETE; INSERT/UPDATE recognised and refused),
  the RPN analysis (`SWbemRpnEncodedQuery`), the association-query parser (`SWbemAssocQueryInf`,
  its object path parsed by `CLSID_WbemDefPath` through `CoCreateInstance`, as XP does), the
  query text, and the registry of analyses handed out that `FreeMemory` consults.
* Registration as on XP: `HKLM\SOFTWARE\Classes\CLSID\{clsid}` (class name) and
  `InprocServer32` (the module's own path as loaded, `ThreadingModel` Both), for the two
  classes Windows 2000 lacks only.

**Held to XP.** `test/wmiutilstest.c` runs `test/wmiutils_cases.txt` (157 path cases, 162 WQL
statements, 30 association queries, the objects' interfaces and a query object's life cycle)
against a wmiutils.dll it loads directly. On Windows 2000 (W2K SP4 + Rollup 1, each DLL
registered with regsvr32 in turn) XP's DLL and ours give **byte-identical reports: 12 sections,
8 684 lines** -- XP's is `test/wmiutils_xp_reference.txt`. The same program is compiled on the
host with the module (`test/host/wmiutils_hosttest.py`: 32-bit, ASan + UBSan + LeakSanitizer,
the reference compared line for line, registration, unload rules, non-ASCII case folding without
an invariant locale, 8 threads at once).

**XP behaviour kept on purpose** (clients written for XP saw it): the keyword table's binary
search never finds `__QUALIFIER`/`__THIS` (out of order) nor DATEPART's `MONTH`; `AS alias`,
`WITHIN`, array subscripts and hexadecimal numbers are syntax errors; `NOT` takes the whole
condition after it; a constant on the left is moved to the right (`1 < B` = `B > 1`); a
`FROM [namespace]` query parses but its RPN analysis fails with `WBEM_E_OUT_OF_MEMORY` (XP's
code takes the successful copy of the namespace for an allocation failure); joins parse, their
RPN is `WBEM_E_INVALID_QUERY`; XP's integer limits (e.g. 23058430092136939500 is accepted as
4611686018427387884: its overflow test misses that wrap); `RemoveAllScopes` removes half the
scopes; `SetScopeFromText` is `WBEM_E_NOT_AVAILABLE`; and the rest listed in the sources.

**Deliberate deviations** (only where XP has no usable behaviour): a NULL argument XP
dereferences (crash) fails with `WBEM_E_INVALID_PARAMETER`; `FreeMemory` on a query object with
no parse answers instead of crashing; `SetLanguageFeatures` keeps at most the 40 features its
array holds (XP overruns it); the RPN select list of a three-part column name carries the names
(XP copies them with a wrong indirection and returns two characters of a heap address); an
analysis that cannot be recorded for `FreeMemory` is not handed out; `DllRegisterServer`
reports a failed registry write (XP returns S_OK whatever happens); XP's leftover "EMIT:"
console trace in `ISNULL(...)` is not reproduced. Names compare without regard to case beyond
ASCII as they do on XP: XP folds non-ASCII characters with the invariant locale, which Windows
2000 does not have (`LCMapStringW` refuses LCID 0x7F there, so XP's own DLL on Windows 2000
would compare them unfolded); the module then folds with the system default locale, whose
lower-case mapping is the same single casing table on every Windows 2000 language edition.
A class factory someone holds counts as a live object for `DllCanUnloadNow` (XP's does not:
there WMI itself keeps wmiutils.dll loaded, while on Windows 2000 only XP-era providers use it,
and OSPPWMI keeps the path parser's factory from `Initialize` on -- without the count COM's
`CoFreeUnusedLibraries` could unload the DLL under that cached factory between two queries).

**Validated on Windows 2000** (upgrade acceptance run #7, 2026-12-08, `harness/run-acceptance.sh
--upgrade`): the installer logged `wbem\wmiutils.dll ... Done`, phase B found it byte-identical to
the media, wbemcore.log records no provider failure any more, and `OSPP.VBS /dstatus` returned
"Office 14, OfficeProPlus-KMS_Client edition", "---OOB_GRACE---", 0x4004F00C ("running within the
valid grace period"), "REMAINING GRACE: 30 days" -- exactly XP's answer for a KMS client without a
KMS host. Run #8 repeated it with the final DLL (factory lifetime, casing fallback): same answer;
and on the comparison VM that DLL's 12-section report is still byte-identical to XP's.

**Installer.** The package's new `wbem\` folder holds the DLL; `ExWrapperSetup` copies it to
`GetSystemDirectoryW()\wbem` (no fixed path; the folder is created only if missing), calls
its `DllRegisterServer`, records it (`WbemModule<n>`), and on removal calls
`DllUnregisterServer` before deleting it.

**Not covered (no client known):** `IWbemQuery::TestLanguageFeatures` and `GetQueryInfo` are
`E_NOTIMPL` on XP too; the purpose of the eleventh slot of XP's query vtable (one argument,
returns S_OK) is unknown and it is reproduced as exactly that.

### Office 2010 SPP: loader shims (session: Office on W2K)

Installing Office 2010 Professional Plus on W2K requires its setup and Software
Protection Platform (SPP) binaries to load and run. Each imported XP/2003 entry point
W2K lacks is supplied by a shim resolved by name/ordinal — **no Office or system binary
on disk is modified** (project rule). Shipped this session, each verified by the target
binary loading and running on W2K:

- **ExRpcrt4** (rpcrt4 forwarders) — `osppsvc.exe` / `osppc.dll` / `osppobjs.dll`
  statically import three XP rpcrt4 additions W2K does not export, so they fail to load
  outright: `I_RpcExceptionFilter`, `I_RpcBindingInqLocalClientPID`,
  `RpcServerInqCallAttributesW`. The module also carries `RpcServerRegisterIfEx` and
  `RpcBindingSetAuthInfoExW` entry points used to bring the SPP RPC server up as a
  service (security-callback / endpoint path; the port-SD substitution that lets the
  S-1-5-20 service be reached). Everything W2K's RPC runtime already has is called
  through its own exports.
- **ExMsi** (msi.dll ordinal 264) — `osetup.dll` imports `MsiSourceListEnumSourcesW`
  (Windows Installer 3.0) **by ordinal**, so W2K's Installer 2.0 (ords 1–240) cannot
  bind it and osetup.dll fails to load. Returns the correct ERROR_UNKNOWN_PRODUCT for a
  not-yet-registered product so setup proceeds. Bound-import/hint subtleties are the same
  ones solved for advapi32 (above).
- **ExDnsapi** (dnsapi forwarder) — `osppobjs.dll` imports `DnsFree` (XP's
  `DNS_FREE_TYPE` dispatcher); W2K shipped only `DnsRecordListFree`. The shim dispatches
  to the genuine W2K free paths; no DNS logic is reimplemented.
- **ExUxTheme** (uxtheme.dll, 53 exports: XP's 48 names and 5 ordinals) — W2K has no
  visual-styles engine. Office setup.exe resolves 50 uxtheme names into a table and calls
  through it without a NULL test, so it faults if the DLL is absent. ExUxTheme is Windows
  XP SP3's own uxtheme code as it runs with the Windows Classic style -- no visual style is
  ever loaded, Windows 2000's look stays the default -- held to XP's uxtheme.dll; see "Windows
  XP's uxtheme in the classic style: ExUxTheme, the fourth round".
- **ExBcrypt** (Bcrypt.dll) — W2K has no CNG and no SHA-2 anywhere. A real Bcrypt.dll
  with genuine, test-vector-verified SHA-256/384/512, SHA-1, MD5, HMAC, `BCryptGenRandom`,
  and RSA PKCS#1 v1.5 `BCryptVerifySignature` + a `CryptImportPublicKeyInfoEx2` equivalent.
  (See the 25004 note below for where this did and did not turn out to matter.)
- **ExCompat.dll / ExSpoof.exe** — per-application and per-process OS-version elevation
  (GetVersion/GetVersionEx/VerifyVersionInfo via registry policy, or PEB fields for one
  process tree), so the XP-era setup and apps run while the real W2K keeps reporting 5.0
  to everything else. No system-wide version lie.

### Office 2010 SPP: WMI provider registration (InstallOSppMof) 1603 — FIXED in ExCompat, VALIDATED on W2K (2026-12-07)

**Symptom.** With 25004 fixed, `ProPlusWW.msi` ran through `InstallExecute` and then rolled back in
`InstallFinalize` with 1603. Windows Installer policy log (logging `voicewarmupx`):

```
CAQuietExec:  "C:\WINNT\system32\WBEM\mofcomp.exe" "C:\WINNT\system32\Wbem\OSPPWMI.MOF"
CAQuietExec:  Microsoft (R) 32-bit MOF Compiler Version 1.50.1085.0007
CAQuietExec:  Parsing MOF file: C:\WINNT\system32\Wbem\OSPPWMI.MOF
CAQuietExec:   (1): error SYNTAX 0X0089: This is not a valid MOF file
CAQuietExec:  Error 0x80070002: CAQuietExec Failed
```

**Underlying cause.** `OSPPWMI.MOF` (UTF-16LE) registers the SPP WMI provider with
`instance of __Win32Provider { ...; HostingModel = "NetworkServiceHost"; }`. `HostingModel` is
a property **Windows XP added** to the `__Win32Provider` system class for decoupled
(out-of-process) provider hosting. Windows 2000's class has no such property and a W2K system class
cannot be extended (adding it through the API: `WBEM_E_INVALID_OPERATION`; a class redefinition in a
MOF silently no-ops), so the store of that instance fails (`WBEM_E_NOT_FOUND`) and mofcomp returns
failure. Windows 2000 hosts every provider in-process inside the WMI service, so the correct W2K
registration is the same MOF without the host selector (verified earlier: it compiles and stores
cleanly).

**Why the earlier ExCompat workaround did not work in a real install.** ExCompat (inside
mofcomp.exe only) redirected the open of `OSPPWMI.MOF` to a hand-made `OSPPW2K.MOF` that had to be
copied next to it beforehand. Nothing deployed that file — not the installer, not the runbook — so in
a real install mofcomp opened a missing file and reported the misleading `error SYNTAX 0X0089 ...
(1)`.

**Fix (ExCompat, `modules/excompat/exc_mofrender.c` + the rendering section of `excompat.c`):** the
Windows 2000 rendering is now made **on the fly**. Inside mofcomp.exe, the in-memory
`ntdll!NtCreateFile` hook lets every open happen normally; for a read-only synchronous open of a
`*.MOF` it reads the file through that handle and, only if the text assigns `HostingModel` inside an
`instance of __Win32Provider` block, hands mofcomp a handle to a delete-on-close temporary file (in
mofcomp's own `%TEMP%`) holding the identical text minus those assignments (line breaks kept, so line
numbers in any message still match). Nothing is staged, no file on disk is modified, no path or name
is hard-coded, both encodings are handled (UTF-16LE with BOM, as Office ships it, and 8-bit), and any
other MOF — or anything the scanner is unsure about — passes through untouched (file position
rewound). The scanner is a small lexer (comments, string/char literals with escapes, identifiers,
braces, semicolons) that only removes `HostingModel = "<string>"... ;` statements at statement start
inside a `__Win32Provider` instance body; class property declarations, other classes' instances,
comments and string contents are never touched. Host suite `test/host/mofrender_hosttest.py`
(ASan/UBSan): 2469 checks incl. fuzzing and — when `EXC_REAL_MOF` points to a copy of Office's
`OSPPWMI.MOF` — exactly one assignment removed with every line kept.

**Validated on Windows 2000 (installer-based run #4):** the same commit action now logs
`MOF file has been successfully parsed` / `Storing data in the repository...` / `Done!`,
`InstallFinalize` returns 1 and Office setup exits with 0 — the first complete Office 2010 ProPlus
install on this Windows 2000 base.

**Deferred:** WMI *autorecover*. `OSPPWMI.MOF` carries `#pragma autorecover`, so its original path is
recorded for repository recovery; a rebuild of the WMI repository recompiles it inside the WMI
service (winmgmt.exe), not in mofcomp, where the rendering is not applied — the OSPP provider
registration would be lost after a repository rebuild (rare: only after repository corruption).
Extending the rendering to winmgmt's recovery compile is the follow-up.

### Office 2010 SPP: service launch — Windows Installer 1920 (session: Office on W2K — DONE, RAM-dump confirmed)

Symptom: late in the install, setup registers `osppsvc.exe` (Office Software Protection
Platform, `NT AUTHORITY\NetworkService`, PE subsystem **5.1**) and starts it — and gets
**Error 1920, "Service 'osppsvc' failed to start."** Not a token or ObjectName problem
(the always-up `ExSvcHost` service mints the NetworkService token and rewrites the
ObjectName to the `.\` form), and not an init timeout.

**Root cause, read straight from a full RAM dump taken at the live 1920 state** (QEMU
`dump-guest-memory`, walked with the self-contained `w2kmem.py`: KDBG → process list →
per-process page tables):

1. `osppsvc.exe` is **absent from the process list** — it never launched. So 1920 is a
   failed **CreateProcess in the Service Control Manager**, not a timeout.
2. The SCM (`services.exe`) **does** carry ExCompat (loaded via AppInit_DLLs, since it
   imports user32) — so mere presence of the resident is not enough.
3. Reading `kernel32!BasepIsImageVersionOk` out of the dump in two processes was the
   smoking gun. The subsystem-version loader gate is per-process copy-on-write; ExCompat
   only relaxes it in a process that is **opted in** (version-spoofed, or listed in
   `HKLM\SOFTWARE\ExWrapper\LoaderRelax`). At the 1920:
   - `services.exe` → stock prologue `8b 4c 24 04 83 f9 03` — **gate CLOSED**
   - `setup.exe` (spoofed) → `b8 01 00 00 00 c2 08` (`mov eax,1; ret 8`) — gate OPEN

   The SCM launches every service with `CreateProcessAsUserW`, which runs that gate **in
   services.exe's own address space**; with it closed, the 5.1 osppsvc image is refused
   (`ERROR_BAD_EXE_FORMAT`) before the process is ever created. The retired image-wide
   on-disk version patch hid this because it relaxed *every* process; the no-binary-patch
   design does not, and nobody had opted in the SCM itself.

**Fix (registry only, no binary patched, permanent, applied by the installer):** opt
`services.exe` into `LoaderRelax` (`ExCompatCfg /relax services.exe`). The resident
ExCompat already in services.exe then relaxes its gate in-memory at every boot, so the
SCM can launch XP-subsystem services. osppsvc.exe itself imports **user32**, so once it
launches it receives ExCompat via AppInit automatically; it is also pre-armed
(`/set osppsvc.exe xpsp3` + `/relax osppsvc.exe`) so its `GetVersionEx` sees XP — no
`CreateProcessAsUserW` hook is needed. Confirmed end-to-end: after the opt-in + reboot a
fresh dump shows `services.exe` with the **relaxed** gate, and the install proceeds past
the 1920. The installer writes all three opt-ins in Step 4 (resident registration).

### Office 2010 SPP: product-key validation 25004 — ROOT CAUSE FOUND AND FIXED: Windows 2000 has no CryptoAPI `PROV_RSA_AES` provider (2026-12-07)

> **RESOLVED (2026-12-07) — supersedes every dated note below in this section.**
>
> **Root cause (confirmed live).** osppsvc.exe's XML-DSIG / XML-Enc license engine opens every
> license check with `CryptAcquireContextW(&prov, NULL, NULL, PROV_RSA_AES /*24*/,
> CRYPT_VERIFYCONTEXT)`. Type 24 — the "Microsoft Enhanced RSA and AES Cryptographic Provider",
> the only CryptoAPI provider with SHA-256/384/512, AES and RSA-OAEP — arrived with XP SP3 /
> Server 2003; Windows 2000 has none, so the call fails with `NTE_PROV_TYPE_NOT_DEF`. Every
> license signature check therefore fails at its first step, the signed pkeyconfig is never
> trusted, its encrypted payload is never decrypted, and the product-config collection
> `[this+0x48]` stays empty → `0x80041023` → `0xC004F050` → 25004. GDB capture filtered to
> osppsvc's CR3 (`vm/capture_cryptoapi.py`): two `PROV_RSA_FULL` acquires succeed, then
> `FAIL CryptAcquireContextW -> NTE_PROV_TYPE_NOT_DEF caller=osppsvc.exe+0x2a94f4
> provType=PROV_RSA_AES`, and the validator is reached with `[this+0x48]=0`. This explains every
> earlier observation below (licenses stored but unusable; not version; not timing; invisible to
> the GetProcAddress trace because `CryptAcquireContextW` is a static import). The earlier "crypto
> excluded" conclusion only ever covered CNG/BCrypt (ExBcrypt), never CryptoAPI.
>
> **Fix — from foundations, nothing patched** (detail in **B13** above): a PROV_RSA_AES provider
> for Windows 2000 in ExAdvapi (`modules/exadvapi/exadvapi_aesprov.c`) on the shared static crypto
> library `core/crypto` (`excrypto.lib`: SHA-1/2, AES, Montgomery RSA with CRT + fault check,
> PKCS#1 v1.5, OAEP), and 26 CryptoAPI entry points (`exadvapi_cryptoapi.c`) that route by handle —
> native advapi32 always first, only an ephemeral type-24 request the native CryptoAPI rejects is
> served by the new provider. They first reached osppsvc.exe through an in-memory rewrite of its
> own advapi32 import slots at ExAdvapi's process attach; since 2026-12-08 the augmented advapi32
> forwards its CryptoAPI exports to them, so the provider is system-wide as on XP (every Office
> application needs it as well -- see B13 and "Office 2010 applications: the license cannot be
> verified"). Verified on the host against Python `cryptography` (2563 + 296 checks then, 342
> now; ASan/UBSan/TSan clean) and on Windows 2000 by `test/aesprovtest.c` (15/15 known-answer
> checks then, 20/20 with the system-wide checks now).
>
> **Status — CONFIRMED on Windows 2000 (2026-12-07, installer-based run #3).** With the provider
> deployed by the current `ExWrapperSetup.exe`, the Windows Installer policy log of
> `ProPlusWW.msi` shows `CAInstallSppPlugin` and `CAInstallLicenses` complete — every license
> installs, then `Installing PIDKEY` → `Starting ConsumeRight` → `InstallExecute. Return value 1`.
> The product key is accepted: **25004 is fixed.** The provider's trace shows osppsvc acquiring the
> type-24 context and verifying an RSA-2048/SHA-1 XML-DSIG signature successfully. The install then
> stopped at the NEXT, unrelated blocker — the `InstallOSppMof` commit action (Windows Installer
> 1603) — see the section "Office 2010 SPP: WMI provider registration (InstallOSppMof) 1603".


> **[SUPERSEDED by the RESOLVED note above — kept as the diagnostic record.] STATE BEFORE THE ROOT
> CAUSE WAS FOUND (2026-12-07).** Three things were *proven*, one hypothesis was under test:
>
> **(P1) It is NOT a cache / state-pollution problem.** A full clean-state reinstall — every
> prior SPP + Office artifact wiped first (the whole `%ALLUSERSPROFILE%\Microsoft\
> OfficeSoftwareProtectionPlatform` store, `HKLM\SOFTWARE\Microsoft\OfficeSoftwareProtectionPlatform`,
> `HKLM\...\Office\14.0`, the install target, `MSOCache`, `Config.Msi`; all paths derived at
> run time, never hardcoded — see `vm/CLEANUP.BAT`) — reproduces 25004 identically with the
> product-config collection `[this+0x48]` **still NULL**. So a stale/corrupt token or plugin
> cache is not the cause.
>
> **(P2) The validator runs inside `OSPPSVC.EXE` itself, and that process IS version-XP.** The
> 2026-12-07 GDB capture (`vm/capture_pop_clean.py`) resolved the process at the validator
> breakpoint by walking the user-mode TEB→PEB→`ImagePathName`: **pid 0x3e4, image
> `...\OfficeSoftwareProtectionPlatform\OSPPSVC.EXE`**. Combined with the earlier frozen-RAM
> proof that osppsvc's PEB is stamped to XP 5.1.2600, the OS-version hypothesis is now
> **doubly eliminated** — the exact process doing the validation already sees XP and still
> yields an empty collection. (`/set osppsvc.exe xpsp3` is kept: correct and harmless, but not
> the fix.)
>
> **(P3) Static RE of the config loader is impossible by design — it is Microsoft _Warbird_.**
> `FUN_6f08241f` (the builder of `this`, whose `[this+0x48]` embedded collection the validator
> reads) is not a config loader at all: full `rea decompile` shows a Warbird runtime
> decrypt/anti-tamper stub — LCG keystream `*0x343fd + 0x269ec3`, per-page
> `VirtualAlloc(PAGE_EXECUTE_READWRITE)` scratch, byte-feistel decrypt keyed by a 6-byte hash,
> a per-blob checksum (`local_e == *(pcVar1+8)`), base-relocation fixups, and inline parameters
> read past the call via `unaff_retaddr`. The real product-config load/parse exists in cleartext
> only transiently at run time, so it cannot be read statically. This confirms the right tools
> are **GDB + RAM dumps**, not static REA.
>
> **Authoritative setup-log diagnosis (2026-12-07, silent install logging to FAT so setup
> returns an exit code instead of hanging on the modal dialog; `vm/GOFFDIAG.BAT`):** in the
> deferred execute sequence — `CAInstallSppPlugin.x86` → **Return value 1 (the Office SPP plugin
> manifest `osppobjs-spp-plugin-manifest-signed.xrm-ms` installs OK)**; `CAInstallLicenses`
> installs the licenses (the SPP store afterwards holds `tokens.dat` + `Cache\cache.dat`, i.e.
> the pkeyconfig **is** on disk) and then logs **`Error: Failed to install proof of purchase.
> HResult: 0xc004f050.`** → `Error 25004` → Catalyst return code 25004. So the plugin and the
> key-config are both installed *before* the proof-of-purchase runs, yet osppsvc's in-memory
> collection is empty at that moment. (`SPPREG.TXT` is absent in the dump because the plugin is
> registered as a *license in `tokens.dat`*, not a registry key — the old "Plugins key empty"
> note was a red herring.)
>
> **XP-only shim audit (candidate "W2K-wrong return during the parse"): all correct.** osppobjs'
> XP-only imports resolve through the augmented kernel32/advapi32 to ExKernel/ExAdvapi:
> `EncodePointer`/`DecodePointer` (verified exact inverses, native x86 `ROR(cookie^ptr,
> cookie&0x1F)` algorithm), `GetModuleHandleExW`, `GetUserGeoID`, `IsWow64Process`,
> `SystemFunction036`. No statically-visible defect — expected, since the deciding call is
> inside the Warbird-encrypted parse.
>
> **(H1) osppsvc config-load/reload timing — TESTED and REFUTED (2026-12-07, `vm/run-pass2.sh`).**
> The idea was: osppsvc loads its product-config DB once at service start; during install it is
> demand-started *to service the license installs themselves*, caching an **empty** DB *before*
> those configs are written to `tokens.dat`, and never reloads before the same-session
> proof-of-purchase. Decisive test: boot a machine whose `tokens.dat` **already** contains the
> plugin manifest + pkeyconfig (left by the prior GOFFDIAG attempt — the MSI rolls back the
> Office *files* but osppsvc's store survives) and re-run licensing, so a freshly demand-started
> osppsvc reads the already-present configs. **Result: the collection is STILL NULL**
> (`[this+0x48]=0`, count 0; pid 0x3b8, again inside `OSPPSVC.EXE`). So it is **not** a
> timing/reload problem — a fresh osppsvc that reads the already-installed configs *still*
> produces an empty collection. H1 is eliminated.
>
> **(H2) THEREFORE: the W2K divergence is in the config LOAD/PARSE itself — current lead.**
> osppsvc reads `tokens.dat` (configs present) but fails to turn them into the in-memory
> product-config collection on W2K. The parse lives in the Warbird-encrypted region (P3), so it
> is opaque statically; it must be traced at run time. Candidate sub-causes, in order to check:
>   1. **Signature verification of the signed configs** — the plugin manifest and pkeyconfig are
>      signed XrML (`.xrm-ms`); osppsvc verifies before accepting them into the collection. The
>      crypto is SHA-256 / RSA via the **ExBcrypt** CNG shim (W2K has no CNG). If a verify
>      diverges on W2K the config is silently rejected → empty collection. (NB: the earlier GPA
>      trace proved *no dynamic* crypto resolution *during the PoP handler* — but that handler
>      bails on the already-empty collection; the LOAD/enumerate path that builds the collection
>      is separate and its crypto is statically imported, so GPA would not see it.)
>   2. **XrML/XML parse** — cf. the *same* setup log showing `XML document load failed for file:
>      ...BRANDING.DLL HResult: 0x1` (an MSXML load divergence on W2K). If osppsvc's config parse
>      hits the analogous MSXML/stream behaviour, the configs don't load.
>   3. **A specific registry/file read** that returns differently on W2K during enumerate.
> Next diagnostic: a **startup** file/registry/crypto trace of osppsvc (not just at the
> validator — the load happens at service start, before the validator). `vm/capture_regtrace.py`
> traces advapi32 `Reg*` (VAs for the deployed augmented advapi32 recorded in
> `FINDINGS_25004.md`); the ExBcrypt diagnostic build (`-DEXB_TRACE`) logs every hash/verify to
> COM1 with its result. Watch for a verify that returns failure or a config entry that is read
> then dropped.

> **HYPOTHESIS, NOT confirmed (2026-12-04 — an earlier "RESOLUTION" note here was premature and
> is retracted). [SUPERSEDED by the 2026-12-07 note above — OS-version is now eliminated.]**
> 25004 **still reproduces** with `/set osppsvc.exe xpsp3` applied (the
> installer dialog shows *"Error 25004 … (System error: -1073418160)"* = `0xC004F050`; the
> ~684 MB written is pre-PIDKEY staging and the missing `rc=` was setup blocked on the modal
> error dialog, not progress). The *idea* under test: the empty config collection
> (`[this+0x48]` NULL, below) is the symptom; the suspected cause is `osppsvc.exe` seeing real
> W2K 5.0.2195. osppsvc is SCM-launched (not a child of setup), so it inherits neither the
> `_COMPAT_VER_NNN` env-var spoof (ExKernel) nor setup's PEB; `E:\GOFF4.BAT` had issued only
> `/relax osppsvc.exe`, never `/set`. Adding `/set osppsvc.exe xpsp3` makes the entry save
> (ExCompatCfg `/status` lists it) — **but 25004 persists**, so either the ExCompat PEB stamp is
> not actually reaching osppsvc at run time, or the version is not the cause at all. **Decisive
> next test:** GDB capture of osppsvc's live PEB OS-version (break `GetVersionExW`, filter to
> osppsvc CR3; a live-RAM PEB read failed because osppsvc had already idle-exited). Current
> status also tracked in `HANDOFF/STATUS.md` §"Error 25004 — OPEN".

**Historical diagnosis (kept for reference).**

**Confirmed current state (full-speed traced run).** With the `PROPLUS` cruft removed (see
below) the install now gets past `InstallFiles` and reaches the deferred **"Installing
PIDKEY"** step, which fails with **25004 / SL_E_INVALID_PRODUCT_KEY (0xC004F050)** — now
**reproducible on every run that reaches it** (serial marker `setup-exit=25004-try1`). So
25004 is *not* resolved; it is the confirmed, isolated blocker.

> **RESOLVED FORK (2026-12-03, live GDB capture on the clean Rollup1 image).** The prior
> open question — is the validator's config collection `[this+0x48]` *empty* or *populated-
> but-mismatched* — is now answered: **EMPTY.** A late-attach capture at the PIDKEY handler
> (diagnostic ExRpcrt4 with the self-contained `-DEXRPC_HANDLER_PAUSE` marker; a hardware
> breakpoint at OSPPOBJS `0x7c056`, the validator dispatch, hit 16×) read `ecx = this =
> 0x000ae778` and **`[this+0x48] = 0x00000000` every single time**, with the whole
> `[this+0x40..0x68]` region zeroed. So the product-config collection is a **null pointer**:
> the configs are **never loaded** into osppsvc's in-memory validator cache on W2K. The
> matcher therefore finds zero candidate groups → `0x80041023` → `0xC004F050` → 25004. This
> rules out the group-ID-computation theory and points the fix squarely at the **config
> load/registration path** — the licenses are installed into the token store mid-install
> (confirmed populated), but osppsvc's validator cache is empty when PIDKEY runs, i.e. a
> stale/never-populated cache that a reload or the SPP-plugin registration should fill and
> that step is missing or failing on W2K. (The capture also proves the 1920 fix end-to-end
> from the installer: the handler only runs because osppsvc launched and loaded OSPPOBJS.)
> Capture tooling: `vm/pidkey_capture.py` (TCP gdbstub, reuses `w2kdbg.Dbg`). NOTE for next
> capture: clear the HW breakpoints before detaching, or osppsvc re-hits one after detach and
> the guest halts for an absent gdb (resume by reconnecting, `z1` the addresses, continue).
>
> **Follow-up (2026-12-03, same session) — direction narrowed three ways:**
> 1. **The install is keyless.** The only `config.xml` on the Office source (E:) is the default
>    (all-commented), and `GOFF4.BAT` writes an `OIC.XML` with no `PIDKEY`, so "Installing
>    PIDKEY" is applying the **GVLK** (KMS client key) setup auto-selects for ProPlus. 25004 is
>    therefore **key-independent** — not a bad MAK; the validator rejects even the GVLK because
>    the collection is empty. So the fix is the config load, not the key.
> 2. **Static RE of the collection builder is blocked by OSPP's anti-tamper obfuscation.**
>    `rea decompile` (Ghidra engine) of OSPPOBJS: the validator dispatch `FUN_6f07c056`
>    branches on descriptor type to a lookup then tail-calls the final matcher `FUN_6f07be7f`;
>    `this` (the config object, `[this+0x48]` = its collection) is built by `FUN_6f08241f`,
>    called from `FUN_6f07c16d` which then invokes the dispatch with `this` in ecx (the
>    decompiler's `this=0` is a missed `ecx=eax` from the prior call). But `FUN_6f08241f` is a
>    whitebox transform — LCG `*0x343fd+0x269ec3`, VirtualAlloc'd scratch pages, byte
>    permutation with a 6-byte XOR key — **not statically interpretable.** The empty-collection
>    cause must be found at runtime.
> 3. **GPA diagnostic built to find a missing W2K export on the load path.** OSPP is a Vista+
>    component; the already-fixed crypto bug was exactly "OSPPOBJS resolves a Vista+ export
>    (`CryptImportPublicKeyInfoEx2`) via GetProcAddress → 0 on W2K → silent failure." A missing
>    export on the pkeyconfig/config-load path would leave the collection empty the same way.
>    New build flag **`-DEXRPC_GPA_TRACE`** (`modules/exrpcrt4` → `build/ExRpcrt4-gpa.dll`)
>    logs every by-name resolution through the patched OSPPOBJS/OSPPCEXT GetProcAddress slot to
>    COM1, with a cached handle and **without** the per-RPC `EXRPC_SERVER_TRACE` flood, so the
>    install runs full speed. Deployed by a one-line copy added to `E:\GOFF4.BAT` before it
>    launches setup — osppsvc is demand-started, so `system32\ExRpcrt4.dll` is unlocked then.
>    **Caveat / next step:** the crypto trace already proved OSPPOBJS makes *no* dynamic
>    resolutions **during the handler** (it bails early on the empty collection). If the GPA run
>    shows no miss on OSPPOBJS's startup path either, the store-read that should populate the
>    cache lives in **OSPPC.DLL / OSPPSVC.EXE** (not currently patched) — extend
>    `ExEnsureCryptRedirect` to patch their GetProcAddress slots and re-run. If no export is
>    missing anywhere, fall back to the empirical **osppsvc-bounce** fix (force a fresh osppsvc
>    to handle PIDKEY after pkeyconfig lands in the store).

- **Store populates correctly on W2K (confirmed fresh this run).** `TOKENS.DAT` (~2.4 MB)
  and `Cache\CACHE.DAT` are written to
  `C:\Documents and Settings\All Users\Microsoft\OfficeSoftwareProtectionPlatform\` (the
  correct W2K location — directly under `All Users\Microsoft`, not under `Application
  Data`), timestamped to the run. `TOKENS.DAT` holds `sl.PKEYCONFIG.SIGNED` plus the product
  licenses for all three ltKMS ACIDs (`6F327760`, `FDF3ECB9`, `191301D3`); `cache.dat`
  indexes each with a **SHA-256** digest computed on W2K via the ExBcrypt CNG shim (the
  store's own integrity hashing works). So the data the lookup needs is present on disk.
- **Crypto is excluded at runtime, not just statically.** An instrumented build of our own
  `Bcrypt.dll` (COM1 trace, `-DEXB_TRACE`) was deployed and the install re-run at full
  speed. Across the entire run — including the proof-of-purchase handler that returns
  25004 — there is **zero** `ExRsaImportPublicKeyInfoEx2`, **zero** `BCryptVerifySignature`,
  and **zero** `GetProcAddress(CryptImportPublicKeyInfoEx2)` redirect. ExRpcrt4's
  GetProcAddress hook (which logs *every* by-name resolution through OSPPOBJS's patched
  slot) logs none during the handler either. OSPPOBJS makes no dynamic resolutions on the
  failing path — it bails early, before any crypto. (See the "Ruled out" note below for the
  static-vs-dynamic reconciliation.)

So the failure is upstream of any signature check: the product-key→SKU **hint lookup
returns empty** despite the populated store, taking the degenerate null-descriptor path.
The reverse-engineered trace below stands; the open question is *why* the hint / `method@
0x80` lookup comes back empty on W2K. Next step: capture the hint value and `method@0x80`
return at runtime by letting the install run full speed under the qemu gdb stub with **no
client connected**, then connecting gdb only at the handler window — ExRpcrt4 emits a
one-shot pause marker right after it patches OSPPOBJS, giving a window to attach and set the
four handler breakpoints, so only the handler (not the whole install) runs under the
TB-chaining-disabled slowdown. (A full install under gdb-with-breakpoints is ~tens of times
slower and not viable; an earlier attempt also self-skipped on a stale install guard whose
LFN name `fatdel` could not match — the guard is now a plain 8.3 name, `RPCDONE.FLG`.)

Originally-observed failure: with setup running and `osppsvc` up, the licenses
(`sl.PKEYCONFIG.SIGNED` + the product `.PL/.OOB/.PPDLIC`) install via `CAInstallLicenses`,
but the "Installing PIDKEY" step failed with
**25004 / SL_E_INVALID_PRODUCT_KEY (0xC004F050)**.

Instruction-level failure chain (OSPPOBJS.DLL, image base 0x6f000000; proof-of-purchase
install RPC → handler at RVA 0x64591). Confirmed by a **late-attach gdb capture**: the
install runs at full TCG speed under the qemu gdb stub with no client connected; our
ExRpcrt4 shim (`-DEXRPC_HANDLER_PAUSE`) emits a one-shot `EXRPC-PAUSE-READY` marker right
after it patches OSPPOBJS and idles ~40s, and gdb attaches only in that window — so only
the handler runs under the breakpoint slowdown.

Captured facts (key = `VYBBJ-TRJPB-QFQRF-QFT4D-H3GVB`, the legit Office 2010 ProPlus GVLK):
- **Hint lookup `SppPkeyHintSkuId` (0x64a60): succeeds** (`eax=0`) but returns an **empty
  hint** → handler takes the `method@0x80` path.
- **`method@0x80` (via `esi->[0x30]`): succeeds** (`eax=0`) and builds a **valid, non-null
  descriptor** at `[ebp-0x4c]` = `{size=0x14, ver=2, dataPtr, 3, 3}`. (This overturns the
  earlier "null descriptor" reading, which predated the fully-populated store.)
- Handler `0x64c1e` calls the validator `0x7c204(key, descriptor, 0, &esi[0x5d4])` →
  `0x7c16d` → `0x7c056`. `0x7c056` dispatches on the descriptor version (=2) to `0x7b32b`,
  which loops the key's candidate groups (count 3, from the descriptor data) and looks each
  up in the config collection `[this+0x48]` via `0x6f722`.
- **The lookups miss**: `0x7b32b` returns a **null result-list / zero match count**. `0x7c056`
  then calls the final matcher `0x7be7f(key, a2=0, a3=result-list=0, …)` at `0x7c14d`; with
  the empty list, `0x7be7f` reads entry **count `[this+0x58]=0`** → internal **0x80041023**.
- The handler maps that at `0x64c26` (`0x5f884`) → **`0xC004F050`** (captured `eax=0x80041023`
  → `eax=0xc004f050`), the error reported as 25004.

So, with a valid key and a valid descriptor, the installed product-configs are **not matched**
on W2K: the validator's in-memory config collection does not contain the key's groups. The
config collection is produced by `0x8241f` (called from `0x7c16d`), a global config-cache
loader. Open question (next capture): is that collection **empty** (configs not loaded into
the cache on W2K) or **populated but mismatched** (group IDs computed differently)? That
selects the fix. This is a W2K runtime divergence in SPP config matching — not crypto, not
store population, not a bad key.

**Ruled out — the "missing SHA-256 / CNG" theory (confirmed at runtime).** OSPPOBJS makes
**zero** bcrypt and zero GetProcAddress calls during the PIDKEY handler — now observed
directly, not just inferred: an instrumented `Bcrypt.dll` traced to COM1 shows no key
import and no signature verify across the whole 25004 run (see "Crypto is excluded at
runtime" above). Static vs. dynamic reconciliation: OSPPOBJS *does* contain
`BCryptOpenAlgorithmProvider` / `BCryptVerifySignature` / `CryptImportPublicKeyInfoEx2` as
dynamically-resolved name strings, which is why the CNG angle was re-opened — but those are
the *post-match* signature-verify of a pkeyconfig entry once the key's SKU has been
matched. The failing path never gets that far (the config match comes back empty → the
matcher bails with 0x80041023 before any verify), so the CNG code is present but never
entered. Separately, the module that verifies the signed
licenses during "Populating the Token Store", **OSPPCEXT.DLL**, uses the classic CryptoAPI,
all W2K-native: `CryptAcquireContextW(PROV_RSA_FULL)`, `CryptCreateHash(CALG_SHA1)`,
`CryptHashData`, `CryptVerifySignatureW`, `CryptImportPublicKeyInfoEx` (non-Ex2) — SHA-1 +
RSA via PROV_RSA_FULL, not SHA-256/PROV_RSA_AES. So the W2K SHA-2 gap is not on either
path, and the ExBcrypt CNG shim — a legitimate W2K CNG implementation, still required for
the store's SHA-256 cache integrity — is **not** the fix for 25004.

Store location (from OSPPSVC.EXE strings, resolved via `ExpandEnvironmentStringsW`, which
works on W2K). On W2K `%ALLUSERSPROFILE%` resolves to `C:\Documents and Settings\All
Users`, and the store lives at
`%ALLUSERSPROFILE%\Microsoft\OfficeSoftwareProtectionPlatform\` with `TOKENS.DAT` and
`Cache\cache.dat` beside it.

**Diagnostic dead-ends (not evidence of resolution).** A standalone SLC client
(`test/slpop.c`: `SLOpen` → `SLInstallProofOfPurchase` with `msft:rm/algorithm/pkey/2005`)
is *not* a faithful reproducer of the installer's call — with a null `pbPKeySpecificData`
it fails client-side inside OSPPCEXT (0xC004F016 / 0xC004F014, generated at OSPPCEXT
`0x6bfbf4d0` / `0x6bfbebb8`) before the server match handler ever runs, so its result does
not reflect the osppsvc-side match. The authoritative evidence is the installer's own run:
full-speed with the cruft removed, it reaches "Installing PIDKEY" and returns 25004 **every
time**, so the empty-match is a *reproducible W2K runtime effect that is not yet resolved* —
the open item at the top of this section. (The media is retail Office 2010 ProPlus volume
media that installs cleanly on XP, so a plain data mismatch in the media itself is unlikely;
the difference is a W2K runtime behavior in the hint / `method@0x80` lookup, still to be
pinpointed.)

**Resolved sub-blocker (filesystem cruft, not SPP): Error 1312.** Before the fix, setup's
`InstallFiles` aborted with *"Error 1312. Cannot create the directory
'…\OFFICE14\Office Setup Controller\PROPLUS'. A file with this name already exists"* →
`InstallExecute` returns 3 → rollback. The culprit was a stray 176 KB **file** named
`PROPLUS` (decoded: misdirected `msiexec /L` UTF-16 log text from an ad-hoc run) sitting
where setup must create the `ProPlus.WW` **directory**. Rollback never removes it (it is not
part of the install), so a retry loop stalled on it indefinitely. **Fixed** by removing that
leftover file (disk-state cleanup, not a binary patch); the install now proceeds past this
point and reaches PIDKEY (where it hits 25004, above). This was accumulated cruft from
repeated rolled-back test installs, not a shim or compatibility defect.

================================================================================
## Windows Installer 4.5 on Windows 2000 (KB942288) -- bring-up (2026-12-01)
================================================================================

Goal: make Windows Installer 4.5 (msi.dll/msiexec.exe/msihnd.dll 4.05.6001.00,
extracted from WindowsXP-KB942288-v3-x86.exe) run on Windows 2000 by filling only
the genuinely-missing foundation in the ExWrapper shims -- reusing what already
exists, never duplicating.

### Foundation gap: only ONE new wiring line
A definitive diff of every by-name import of the three 4.5 binaries against the
*actual* stock W2K export tables (tools: tmp pe_tool.py vs DLLs pulled from
w2kclean) yields exactly three W2K-missing imports, and the shims already
implement all three:
  * kernel32!GetModuleHandleExW  -- already forwarded to ExKernel (for Office).
  * rpcrt4!I_RpcExceptionFilter  -- already forwarded to ExRpcrt4.
  * ntdll!RtlRandomEx            -- already IMPLEMENTED in ExNtdll, but ntdll was
                                    never export-augmented, so it was not reachable
                                    by a name import.
So the entire new foundation work was to **export-augment ntdll** (the first time
ntdll itself is augmented; kernel32/user32/advapi32/msvcrt/rpcrt4/dnsapi/msv1_0
were already) with a single forwarder, reusing the existing implementation:
    tools/extend_pe_exports.py  ntdll.dll  ntdll_ext.dll  RtlRandomEx=ExNtdll.RtlRandomEx
The augmented ntdll keeps all 1187 originals byte-for-byte and the W2K DLL-load
subsystem-version relaxation (so the subsystem-5.1 msi.dll still loads). Deployed
by vm/deploy_msi45.sh into the test image vm/w2kmsi45.img (clone of w2kclean + the
full shim layer + augmented ntdll + the 4.5 binaries + msimsg .mui).

### What works (validated on w2kmsi45, VM2)
  * msi.dll 4.5 (MajorSubsystemVersion 5.1) loads under the loader-relax.
  * msiexec.exe 4.5 runs and renders its UI (`msiexec /?` dialog) -- engine +
    msihnd UI path functional on shimmed W2K.
  * The MSIServer **service** registers and starts: `msiexec /regserver` then
    `net start MSIServer` both return 0. (A bare drop-in of the 4.5 binaries over
    W2K's 2.0 MSIServer registration gives ERROR_INSTALL_SERVICE_FAILURE 1601
    until /regserver re-registers the service for 4.5 -- the standard step.)

### Remaining (open) -- server-side install handoff, error 1603
A quiet `/i … /qn` elevates by "Running entire install on the server" (the
MSIServer LocalSystem process). The client log (MSI (c) …) shows it grabs the
execution mutex, enables privileges, then `MainEngineThread is returning 1603`
within ~234 ms -- and NO server-side (MSI (s)) log is produced anywhere (checked
C:\WINNT\Temp and the Administrator/profile temps), i.e. the server process fails
*before* MSI logging initialises. Same failure for a missing package and for a
real one (webfldrs.msi), so it is the handoff path, not package content.

INVESTIGATION 2026-12-01 (this session): two earlier hypotheses were tested and
REFUTED, narrowing the fault to MSI 4.5's own server-side engine init.
  1. "Server mis-detects the OS because the version spoof doesn't reach the
     LocalSystem service" -- REFUTED. msiexec.exe statically imports USER32.DLL
     (8 fns), so the MSIServer service process loads user32 and therefore gets
     ExCompat via AppInit_DLLs and IS version-spoofed like the client.
  2. "A Windows-2000-vs-XP RPC/DCOM security incompatibility in the handoff (the
     osppsvc class: v2 RPC_SECURITY_QOS / MUTUAL_AUTH that W2K rejects)" --
     REFUTED by a live trace. A diagnostic ExRpcrt4 (built -DEXRPC_SERVER_TRACE
     with the trace gate widened to the msiexec processes; reverted after) logged
     the whole handoff:
       * msi.dll's client->server transport is direct RPC, NOT ole32 DCOM
         (imports RpcStringBindingComposeW -> RpcBindingFromStringBindingW ->
         RpcBindingSetAuthInfoExW -> NdrClientCall2; "Cloaking" is RPC QOS, not COM).
       * EVERY RpcBindingSetAuthInfoExW bind returns 0 (success): client ->
         "NT AUTHORITY\\SYSTEM" and -> "<DOMAIN>\\Administrator", authnSvc=0x0a
         (NTLM), authnLevel=0x02 (CONNECT), Capabilities=0x01 (MUTUAL_AUTH),
         ImpersonationType 0x02/0x03 (IMPERSONATE/DELEGATE). Crucially the QOS is
         Version=1, so ExRpcrt4's v2->v1 downgrade shim is NOT even in MSI's path
         (all pass-through) -- it neither helps nor hurts MSI.
       * The MSIServer interfaces register fine (RpcServerRegisterIfEx flags
         0x1/0x3, ifCallback=NULL => 0) -- no security callback, so the osppsvc
         RpcServerRegisterIfEx no-auth-callback fix is irrelevant here.
       * No I_RpcExceptionFilter hit -- the server does not fault in its stub; it
         returns a clean error code.
     => the RPC auth/binding/transport layer is HEALTHY. The 1603 originates
     INSIDE MSI 4.5's server-side engine init, before logging, package-independent
     -- i.e. in impersonation / install-session creation / early object setup, an
     MSI-internals matter, not a shim/security gap.

Remaining candidate causes to probe next (server process, pre-logging):
  * A dynamically GetProcAddress-resolved XP-only API returning NULL in the
    LocalSystem context that a static import scan cannot see (classic clean
    early-abort): instrument GetProcAddress in the msiexec server process and log
    NULL results.
  * An impersonation-level mismatch: the client requests DELEGATE (0x03) but W2K
    NTLM caps at IMPERSONATE; if the server requires delegate it aborts.
  * A W2K-vs-XP object-namespace/session difference (e.g. "Global\\" naming) in
    the server's install-session objects.
Tooling note: static decompile of msi.dll's handoff is awkward -- Ghidra does not
bound the MainEngineThread handoff function (reached indirectly), so `rea decompile`
by address/file-offset fails with "no procedure contains that address." Prefer
live capture (gdb on VM2, or a scoped GetProcAddress trace) over static RE here.
A reduced-UI (`/qr`) install is NOT a client-side cross-check: /qr is interactive
and hangs at the Welcome dialog; only full-UI with driven input exercises the
client-side engine.

### msimsg (blank dialog text)
4.5's msimsg.dll is a 2.5 KB MUI *stub*; the actual message strings live in
msimsg.dll.<lang>.mui (resource-only DLLs). W2K has no MUI redirection, so the
stub yields empty text. Fix under test: deploy the locale-matched .mui AS
system32\MSIMSG.DLL so msi.dll loads the strings directly -- reuses Microsoft's
own per-language resources, so it satisfies the all-W2K-languages rule by
selecting the .mui for the running system's UI language at deploy time.
(Superseded 2026-12-22, B26: msi.dll 4.5 carries its own downlevel MUI loader and finds the resource at
system32\MUI\<language id>\msimsg.dll.mui; the copy beside msimsg.dll serves only the neutral language. The
installer now puts it where the loader looks.)

### /qn server-handoff 1603 -- gdb investigation, four hypotheses RULED OUT (2026-12-01, cont.)
A live gdb session against the VM2 qemu gdbstub (software/finish breakpoints via a
Python gdb script; msi.dll loads at its PREFERRED base 0x3fde0000 on this image,
not 0x745e0000) established, for the quiet /qn server install of webfldrs.msi:
  1. RPC AUTH/TRANSPORT IS HEALTHY. Traced every rpcrt4!RpcBindingSetAuthInfoExW
     bind -- all return 0 (client -> "NT AUTHORITY\\SYSTEM" and -> "<DOM>\\Administrator",
     NTLM, authnLevel CONNECT, MUTUAL_AUTH, v1 QOS so ExRpcrt4's downgrade shim is
     not even in MSI's path). msi.dll's own NdrClientCall2 calls return 0. No
     I_RpcExceptionFilter. The client reaches the server; it is not a bind/auth gap.
  2. VERSION SPOOF REACHES THE SERVICE. msiexec.exe imports USER32, so the
     MSIServer (msiexec /V, LocalSystem) process loads user32 -> AppInit_DLLs ->
     ExCompat -> is version-spoofed like the client. Not an OS-mis-detection.
  3. PRIVILEGES ARE NOT MISSING. Breaking on advapi32!LookupPrivilegeValueW showed
     MSI enumerates the full privilege set and EVERY lookup succeeds (63/63, incl.
     SeImpersonate/SeCreateGlobal/SeManageVolume -- W2K SP4 DOES define these).
     A STATUS_NO_SUCH_PRIVILEGE (0xC0000060) seen earlier was a benign probe, not
     the failure path.
  4. COM CLASS/PROXY REGISTRATION IS NOT THE CAUSE. A REGDB_E_CLASSNOTREG
     (0x80040154) was seen on a DCOM activation whose stack carried no msiexec/
     msi.dll frame (i.e. another process). Explicitly self-registering msi.dll and
     msihnd.dll (regsvr32, both return 0) BEFORE the install does NOT change the
     1603 -- so the handoff does not fail on a missing MSI COM registration.
What is known: the client flattens the server result to 1603 inside the handoff
function at msi.dll+0x39242 ("MainEngineThread is returning %d"); at that point
eax=0x643 and the raw upstream error is already gone from the frame (edx there
points into ole32, so a COM object is involved). NO server-side (MSI (s)) log is
ever produced, so the server-side engine aborts BEFORE it initialises logging --
i.e. in install-session creation / the manager routine's earliest steps, not in
package or action processing (identical for a real vs missing package).
REMAINING (deep, needs server-side RE with MSI symbols or a file/registry trace in
the MSIServer process; the client-side RPC-return captures cannot see it because
the server's MSI error travels in an [out] parameter, not the NdrClientCall2
return): instrument the MSIServer (msiexec /V) process itself -- e.g. hook
ntdll!NtCreateFile/NtOpenKey/NtCreateKey there and log the first FAILING op before
the abort, or single-step its RPC manager routine -- and/or run the same install
on the XP oracle and diff the server-side log. OPEN QUESTION still untested:
whether a CLIENT-SIDE (full-UI, non-server) 4.5 install succeeds at all on W2K;
if it does, only the /qn server-elevated path is affected.

### MSI 4.5 Software Restriction Policy trust check -- SOLVED (client-side), 2026-12-01
The open question above is now answered: a CLIENT-SIDE (full-UI) 4.5 install on W2K
gets ALL THE WAY through the engine -- package trust, FileCost, CostFinalize, the
whole wizard dialog sequence -- and fails only at ExecuteAction, where it switches
to the server ("Switching to server ... Back from server. Return value: 1603").
So the client side is fully working and the ONLY remaining fault is the server-side
execute handoff -- the SAME 1603 the /qn path hits. The two paths have converged.

Getting the client side there required fixing MSI 4.5's package trust check
(msi.dll FUN_3ff19096), which is an XP-era Software Restriction Policy (WinSafer)
evaluation W2K cannot natively satisfy. It failed in two layers, both now fixed:

  LAYER 1 -- GetTokenInformation(TokenSandBoxInert). MSI queries the XP-era token
  class TokenSandBoxInert (15). W2K's GetTokenInformation rejects any class it does
  not know with ERROR_INVALID_PARAMETER (87). Observed live (gdb, class=15,
  caller=msi.dll) and in the client log ("GetTokenInformation failed with error 87
  ... MainEngineThread is returning 1625"). FIX: a behavioral GetTokenInformation
  wrapper in ExAdvapi (modules/exadvapi/exadvapi_token.c), redirected from advapi32
  with the genuine routine preserved at ordinal-only alias 1001 (same mechanism as
  LsaLookupNames; tools/augment_advapi32.py). It forwards every W2K-supported class
  untouched and answers only class 15.

  LAYER 2 -- the SRP decision itself. With layer 1 fixed, MSI proceeded to the SRP
  evaluation and failed at "Unable to reload software restriction policy ...
  GetLastError = 1". RE of FUN_3ff19096 + its helpers showed the decision tree:
    * system/service token  -> "permitted (system or service token)"   (needs SaferCreateLevel)
    * TokenSandBoxInert == 1 -> "permitted (SANDBOX_INERT)"             (needs SaferCreateLevel)
    * TokenSandBoxInert != 1 -> reload path: calls the XP-only advapi32 export
      SaferiChangeRegistryScope (resolved by name from advapi32 via GetProcAddress;
      see msi.dll FUN_3ff14907, which does SetLastError(1)+return 0 when the name
      does not resolve -- the exact GLE=1). W2K has no such export, so this path
      dead-ends.
  W2K has NO Software Restriction Policy subsystem, so SRP governs no token -- the
  accurate value for TokenSandBoxInert on W2K is 1 ("inert"/exempt). FIX: the layer-1
  wrapper returns 1 for TokenSandBoxInert, routing MSI onto the short "permitted
  (SANDBOX_INERT)" path, which needs only SaferCreateLevel(FULLYTRUSTED) -- already
  genuinely implemented in exadvapi_safer.c. MSI resolves the Safer APIs by name
  from advapi32 (msi.dll FUN_3fdf50ee -> GetModuleHandle("ADVAPI32") + GetProcAddress),
  so the three public Safer level names (SaferCreateLevel / SaferCloseLevel /
  SaferGetLevelInformation) are now FORWARDED from the augmented advapi32 to ExAdvapi
  (tools/augment_advapi32.py additions). The non-inert reload path (SaferiChange-
  RegistryScope + SaferIdentifyLevel + SaferComputeTokenFromLevel) is therefore not
  reached and intentionally not implemented; if a future caller needs it, emulate an
  empty/unrestricted policy there. (SaferComputeTokenFromLevel itself is served since
  B29, Windows XP's code: msi.dll calls it for every EXE custom action, outside this
  trust check.)
  VERIFIED: full-UI install log now reads "permitted to run ... (marked
  SANDBOX_INERT)" and the engine runs to ExecuteAction.

So the remaining server-side 1603 (above) is now the single convergent blocker for
both /qn and full-UI (full-UI: "Switching to server ... Back from server. Return
value: 1603" at ExecuteAction).

### server-handoff 1603 -- further probes, more hypotheses RULED OUT (2026-12-01)
Live gdb/traces against the /qn server install (webfldrs), with a 60s pre-install
delay so the breakpoints are armed before the ~234ms server window:
  5. NOT a by-name GetProcAddress NULL. Trace of kernel32!GetProcAddress (0x7c4ee6a9,
     address verified in the augmented kernel32) logged zero by-name NULL resolutions
     through the whole install -- the augmented kernel32's forwarders mean the usual
     XP-API probes now succeed. (So it is not a missing dynamically-resolved export.)
  6. NOT a named-object / file / registry CREATE|OPEN failure that aborts the server.
     Trace of ntdll NtCreateFile/Mutant/Event/Section/Key/Semaphore/NamedPipeFile +
     NtOpen{Mutant,Event,Section} showed only benign system probes (\NLS\NlsSection*,
     \SystemRoot\AppPatch\systest.sdb, \??\PIPE\srvsvc, \??\PSCHED) and the known
     msimsg MUI miss (\??\<sysroot>\system32\MUI\0409|0009\MsiMsg.dll.mui). The one
     MSI-shaped name, "\INSTALLATION_SECURITY_HOLD", is NOT in any MSI binary (it is a
     background system event; caller not in msi/msihnd) -- a red herring. (gdb
     FinishBreakpoint on bare syscall stubs is unreliable for the NTSTATUS return --
     "not meaningful in the outermost frame" -- so object NAMES are trustworthy here
     but the status values are not; names were enough to clear this layer.)
  7. The server emits NO MSI log even with verbose logging FORCED via policy
     (HKLM\...\Policies\Microsoft\Windows\Installer Logging="voicewarmupx" Debug=7):
     no MSI*.LOG in %SystemRoot%\Temp or the systemprofile temp. So the server aborts
     before the engine initialises logging at all -- earlier than command-line /l too.
  8. NOT a GetTokenInformation XP-class rejection in the server. The class capture
     during /qn shows the server never reaches the SRP/trust check -- no class 15, no
     XP-era class; only benign size-probe failures (class 1/4, INSUFFICIENT_BUFFER).
     It aborts well before the package-trust code the client-side fix addressed.
CONCLUSION: the /qn server aborts in its EARLIEST steps -- RPC manager entry /
client impersonation / install-session object setup -- before logging, before the
trust check, package-independent. Remaining live hypotheses: (a) an impersonation-
level/token-duplication step the server does that W2K handles differently; (b) a
higher-level API returning an error the server treats as fatal (not a raw syscall
failure). DECISIVE next probes: process-isolated server tracing (discriminate the
MSIServer process by CR3 so its calls can be separated from the client's), and/or an
XP oracle: run the identical /qn on XP (where the server log DOES exist) and diff the
server-side action/API sequence to find where W2K diverges.

### server-handoff 1603 -- probes 9-11 RULED OUT; CR3 isolation available (2026-12-01)
  9.  NOT impersonation. rpcrt4!RpcImpersonateClient returns 0 (success) on every
      call during /qn; RpcRevertToSelf likewise. (Server-specific: only servers
      impersonate, so this is unambiguously the MSIServer and it works.)
  10. The server never reaches msi.dll's "MainEngineThread is returning %d" site
      (0x3fe19242): a CR3-labeled breakpoint there fires ONLY for the client CR3
      (eax=0x643=1603). So 0x3fe19242 is the client's engine return; the server
      aborts before its own engine thread returns normally -- even earlier than
      first thought.
  11. NOT OS-version misdetection. A CR3-labeled GetVersion/GetVersionExW/A trace
      shows BOTH msiexec processes (client AND the LocalSystem server) spoofed to
      5.1 (XP); only unrelated system processes see 5.0. So the ExCompat version
      spoof DOES reach the server -- confirmed by observation, not just logic.
NEW CAPABILITY: the qemu i386 gdbstub exposes $cr3, so breakpoints can be labeled
by process. The two msiexec processes have distinct CR3s (both 5.1-spoofed); the
server is the 5.1 msiexec that does NOT call NdrClientCall2 for the handoff.
STATE: the server aborts in its RPC-dispatched install-manager routine -- after
impersonation, before session/engine work, before the trust check, before logging,
before the engine thread's normal return, package-independent, ~234ms. msi.dll's
engine functions are not Ghidra-boundable by address (rea decompile of 0x3fe19242
returns empty), so static RE must go via the RPC server interface/manager EPV.
NEXT: identify the server CR3 (NdrClientCall2 caller = client; other 5.1 msiexec =
server), then do a CR3-FILTERED trace of the server's imported-API call sequence to
localize its last successful op / first failing op before the 1603 return.

### server-handoff 1603 -- broad CR3 trace too noisy; needs a focused differential (2026-12-01)
A CR3-labeled trace of early-manager ops (Reg*, OpenProcess/Token, CreateFile[Mapping],
MapViewOfFile, GetTempFileName) + markers across /qn showed the problem with the broad
approach: 10+ processes each doing hundreds of registry ops over the window, and BOTH
msiexec processes call NdrClientCall2 (MSI's client<->server RPC is bidirectional -- the
server makes progress/UI callbacks to the client), so NdrClientCall2 does NOT cleanly
separate client from server, and the ~234ms server slice is buried in system noise with
no timestamps to order it. Conclusion: localizing this pre-logging abort needs a FOCUSED
differential, one of:
  (A) Sequence-numbered, server-CR3-ONLY trace: first positively identify the server CR3
      (e.g. break where only the RPC-dispatched server stub runs -- rpcrt4 NdrServerCall2/
      Invoke under the MSIServer interface -- read its CR3), then trace ONLY that CR3 with
      a monotonic counter so the last op before the abort is unambiguous.
  (B) Matched XP-vs-W2K pre-logging server trace: the XP server LOG does not help (it
      begins at logging-init, after the W2K abort point), so this must be a matched API
      trace on both, diffed -- the first op that differs is the cause.
  (C) Static RE of the MSI RPC server manager EPV: msi.dll's engine functions are not
      Ghidra-boundable by address, so reach the install-manager routine via the
      RPC_SERVER_INTERFACE / MIDL_SERVER_INFO DispatchTable instead.
This is a dedicated deep effort (not a quick fix); the client-side install path is fully
working in the meantime.

### server-handoff 1603 -- ROOT CAUSE FOUND AND FIXED (2026-12-02)  ✅ /qn install returns 0
Approach (A) succeeded. Using sequence-numbered, server-CR3-only breakpoints (the "/V"
server identified by its PEB command line) the pre-logging abort was localized to MSI 4.5's
**begin-transaction** step: MSI message 1041 ("Failed to begin a Windows Installer
transaction %1. Error %2 occurred..."), %1=`C:\WEBFLDRS.MSI`, %2=`1603`. Multi-package
transactions are an MSI 4.5-added feature and the server wraps every install in one.

The engine functions are not Ghidra-boundable by address, so the begin-transaction function
(msi.dll VA 0x3ff12c09..0x3ff12e13) was disassembled with objdump raw-byte decode. The 1603
is set by an **SEH handler** (landing pad 0x3ff12df7 -- `mov esp,[ebp-0x18]` then
err=0x643): an exception is thrown inside begin-transaction and caught. Catching the throw
at runtime (breakpointing kernel32!RaiseException @0x7c4ea48c and ntdll!
KiUserExceptionDispatcher @0x77fa15f8, gated to the begin-transaction window and the server
CR3) showed a **C++ exception (0xe06d7363)** thrown at 0x3ff120e4 in the transaction-manager
**constructor 0x3ff11fa5**, called from begin-transaction at 0x3ff12ca2. (The many 0x40010006
exceptions seen are just OutputDebugString/DBG_PRINTEXCEPTION_C noise.)

The constructor throws when one of three sub-calls fails; reading eax after each at runtime
pinned it to the third: **0x3ff11ec0 returned 0x65b (1627, ERROR_FUNCTION_FAILED)** while the
other two returned 0. 0x3ff11ec0 calls, through a delay-load slot, **I_RpcBindingInqLocalClientPID(NULL,&pid)**
(log string "API call I_RpcBindingInqLocalClientPID failed with error %d") and maps ANY
nonzero status to 1627 → the constructor throws → begin-transaction catches → 1603.

I_RpcBindingInqLocalClientPID is an XP addition absent from clean W2K; ExRpcrt4 already
forwarded it (added for osppsvc), but its implementation returned ERROR_CALL_NOT_IMPLEMENTED
(0x78). That 0x78 was correct for the osppsvc / MSI-3.1-custom-action callers (which tolerate
it), but MSI 4.5's 0x3ff11ec0 turns 0x78 (like any nonzero) into 1627. **So the server-side
1603 was self-inflicted by our own 0x78 stub meeting a new, stricter caller** -- not an RPC,
auth, OS-version, privilege, COM, LSA, or object/file/key failure (all of which were ruled
out earlier, correctly).

FIX (genuine, from the foundation -- not a stub): `ExRpcrt4_I_RpcBindingInqLocalClientPID`
now reads the client pid for real. A diagnostic probe (compiled only with -DEXRPC_PID_PROBE)
dumped the current server-call object (via the genuine rpcrt4!I_RpcGetCurrentCallHandle,
== *(*(TEB+0xF1C)+0xC)) during begin-transaction and found the **Windows 2000 SP4 LRPC
server-call object carries the local client's pid at +0x8C** (XP keeps it at binding+0xB0);
the probe confirmed it held the install client's pid (the `msiexec /i` process) at +0x8C,
distinct from the server's own `msiexec /V` pid at +0xC0, with the object's 0x89ABCDEF
signature @+4 and 0x2000 LRPC type tag @+8 both valid. The implementation validates those two
tags, reads the pid at +0x8C, and reports it only once OpenProcess confirms it still names a
**live** process -- which also rejects a stale/completed call object left on a non-dispatch
thread (the earlier osppsvc/MSI-3.1 finding), falling back to 0x78 there. No fragile OS-version
branch, no hardcoded path, locale-independent.

RESULT: `WEBFLDRS.MSI /qn` now returns **0**. The server log shows `BeginTransaction: Locking
Server`, the full action sequence (InstallValidate → InstallInitialize → InstallFiles [real
FileCopy of FP4AWEC.DLL, 450669 bytes, to C:\Program Files\Common Files\Microsoft Shared\Web
Server Extensions\40\bin] → WriteRegistryValues → RegisterProduct → PublishProduct →
InstallFinalize), and `MainEngineThread is returning 0` on both server and client. This does
not regress osppsvc (now receives the real client pid) or the MSI-3.1 custom-action path
(stale object → pid not live → 0x78 → OS-version trust, as before).

---

### Office 2010 setup.exe launch — the two-part spoof, and the ExSpoof gate-relax regression (2026-12-02)

SYMPTOM: the Office install hung with `setup.exe` getting a taskbar button but no window and
no disk writes. A COM1 ExCompat trace (a `DLL_PROCESS_ATTACH` line logged for every process
that loads the resident) showed the boot processes loading ExCompat but **`setup.exe` never
appearing** — i.e. setup was not loading ExCompat at all, even though `setup.exe` statically
imports `user32` (so `AppInit_DLLs` should reach it).

ROOT CAUSE: `setup.exe` is a **subsystem-5.1 (Windows XP) GUI image**. On stock W2K the loader's
`kernel32!BasepIsImageVersionOk` rejects a `CreateProcess` of any image whose subsystem version
is > 5.0, returning `ERROR_BAD_EXE_FORMAT` (193) to the **launcher**. The install batch launched
setup from a plain `cmd.exe` whose gate is not relaxed — so setup could not be created, and
because it was never created `AppInit`/`ExCompat` never got to touch it. `ExSpoof` (the
per-process PEB spoofer, whose stated job is launching the XP-era installer) had the **same**
defect: it called `CreateProcessW` on setup.exe without relaxing its own gate, so
`ExSpoof setup.exe` failed with 193 too (COM2: `ExSpoof: CreateProcess failed, error 193`). The
launcher-side subsystem-gate relaxation was simply missing from ExSpoof.

FIX: ExSpoof now relaxes its **own** `kernel32!BasepIsImageVersionOk` in memory — the same
RE-verified W2K SP4 signature/anchor/patch the resident uses in `ExcRelaxImageVersionGate`;
copy-on-write page, **on-disk kernel32 untouched** — before `CreateProcessW`, then PEB-spoofs the
child as before. With that, `ExSpoof <SRC>\setup.exe /config C:\OIC.XML` launches setup, and the
COM1 trace confirms `setup.exe` then loads ExCompat and reports: `attach opted-in (spoof+relax)
0x3`, `spoofed build 0xa28`, `gate patched BasepIsImageVersionOk`, `cpw-hook armed`. The model is
therefore two-part: **ExSpoof launches and spoofs `setup.exe` (gate-relax + PEB); ExCompat
(AppInit, once setup maps `user32`) re-applies the version, relaxes setup's own gate, and
propagates the shim via its `CreateProcessW` hook into the 5.1 children setup spawns (`ose.exe`
etc.) that AppInit cannot reach.** The README section "Launching Office 2010 `setup.exe`"
documents the procedure so it is not forgotten again.

UPDATE (2026-12-03) — **the gate signature was SP4-specific and missed on Update Rollup 1.** Once the
augmented kernel32 is rebuilt from the **Rollup 1** base (the 2005-era "with rollup1" baseline the
project now targets), `ExSpoof`/`ExCompat` could no longer find `BasepIsImageVersionOk`: they scanned
for the 9-byte prologue `8b 4c 24 04  83 f9 03  0f 82` (`mov ecx,[esp+4]; cmp ecx,3; jb <near>`), but
Rollup 1's kernel32 encodes the same conditional as a **short** jump — `… 83 f9 03  72 23` — so the
scan returned 0 matches and ExSpoof printed `could not relax the loader gate` then `CreateProcess
failed, error 193`. FIX (`modules/exspoof/exspoof.c` + `modules/excompat/excompat.c`): match only the
**version-independent** 7-byte prefix `8b 4c 24 04  83 f9 03` (stopping *before* the jump, whose
encoding differs by service pack) and confirm the hit with the unique nearby KUSER_SHARED_DATA
NtMajorVersion read `a1 6c 02 fe 7f` (`mov eax,[7ffe026c]`). This 7-byte prefix matches **exactly
once** in both the SP4 and the Rollup 1 kernel32, so the locator is now correct on both. With the
rebuilt ExSpoof, `ExSpoof D:\setup.exe` prints `subsystem-version loader gate relaxed for this
launcher`, Office 2010 `setup.exe` launches on the augmented W2K, and its GUI runs — reaching the
genuine Office prerequisite check (it then requires **MSXML 6.10.1129.0** to be installed).

OPEN: with setup launched+spoofed, a **second** hang remains inside setup's own logic (after
ExCompat loads, before it spawns `ose.exe` or writes to disk). All shims setup/osetup need are
present on the image (ExCore/ExMsi/ExRpcrt4/ExNtdll/ExKernel/uxtheme), and the VM has no NIC (so
it is not a signature/CRL network stall). Office setup on W2K is slow (~30 min), so the next step
is a long watched run (periodic screenshots + serial) to tell "slow init" apart from a genuine
internal hang before debugging deeper.

### MSI 4.5 via the GUI installer — direct-binary deploy (2026-12-02)
The ExWrapper GUI installer (`modules/exsetupgui/exwrapsetup.c`) installs Windows Installer 4.5 by
the **direct-binary** path — the proven one. It ships the 4.5 binaries (`msi.dll`, `msiexec.exe`,
`msihnd.dll`, `msimsg.dll`, `msisip.dll`) plus the per-language message resources in `msi45\`, backs
up the in-box Windows Installer, and swaps the 4.5 binaries into system32 on the same restart that
activates the augmented system DLLs they depend on; it deploys the OS-language `MSIMSG.DLL.MUI` and
registers MSIServer (RunOnce `msiexec /regserver`) post-restart. The verify prints the real msi.dll
version and "pending restart" until the swap applies — never a bare "Done".

This is the path that works because the server-side `/i` **1603 was already root-caused and fixed**
(above): MSI 4.5's begin-transaction calls `I_RpcBindingInqLocalClientPID`, and the old ExRpcrt4
stub's 0x78 (CALL_NOT_IMPLEMENTED) was turned into 1627 → C++ throw → 1603. ExRpcrt4 now reads the
real client pid (W2K SP4 LRPC call object +0x8C), so `WEBFLDRS.MSI /qn` returns 0. That fixed
ExRpcrt4 ships in the installer's `modules\`, and the augmented `rpcrt4` forwards to it, so the
installer-deployed system has the fix.

(An earlier build ran the separate KB942288 redistributable under the spoof instead; that left
`msi.dll` at 3.1 because KB942288 is an XP/2003 Update.exe package and does not lay 4.5 down on W2K.
Replaced by the direct-binary deploy at the user's direction.) The 4.5 binaries are copied straight
into system32 (CopyFileW, reboot-time swap only as a fallback for a locked file) rather than always
pending-renamed: on a clean install they are not in use, so this lands 4.5 at once and keeps the
pending-rename list to just the KnownDLLs.

VALIDATION (2026-12-02):
  * MSI 4.5 /i on W2K — re-confirmed on w2kmsi45 with the current fixed ExRpcrt4: msiver reports
    `msi.dll = 4.5.6001.22159`, and `WEBFLDRS.MSI /qn` runs the full action sequence to
    InstallFinalize with **MainEngineThread returning 0 on both the server and the client** (MSILOG
    shows RegisterProduct/PublishProduct/InstallFinalize = "Return value 1"). The 1603 is gone.
  * Installer deploy mechanism — the augmented-system-DLL delay-reboot swap is proven on a clean
    image: after the installer ran and W2K restarted, comptest showed **10 `[NATIVE]` XP-era kernel32
    functions** (GetModuleHandleExW, IsWow64Process, EncodePointer, InterlockedSList, …) resolving
    from the *system* kernel32 — only possible if the augmented kernel32 went live — plus 98 shim
    functions passing (1 fail: the known-deferred LSA svcauth package).
  * Test-image caveat: a single clean installer→reboot→(msi.dll 4.5 + /i) demo in one shot was not
    captured because the w2kfresh test image was polluted by ~10 iterative install cycles (prior
    runs' pending renames consumed the `msi45\` source files and stacked services/residents, so
    later runs' MSI step found no source and smss rejected the over-long rename pile). This is a
    test-harness artifact, not an installer defect: each link — deploy mechanism, 4.5 binaries, the
    ExRpcrt4 fix, /i returning 0 — is proven independently. A pristine W2K image would show the whole
    cycle in one run.

---

### MSI 4.5 server install on the clean SP4+Rollup1 image — two more root causes, FIXED (2026-12-03) ✅ `/qn` returns 0

Re-validating the whole server-handoff install on the **clean W2K (SP4 + Update Rollup 1)** image — the
baseline the project now targets — surfaced that the 2026-12-02 ExRpcrt4 fix (validated on the plain-SP4
`w2kmsi45` image) had silently regressed, and then exposed a second, independent blocker. Both are now fixed
in `modules/exrpcrt4/exrpcrt4.c` (`I_RpcBindingInqLocalClientPID`), and `MSXML6SD.MSI /qn` — a pure
"entire install on the server" quiet install — runs to `InstallFinalize` with **MainEngineThread returning 0
on both the server and the client**. Diagnosed with a serial/`C:\ORPCLOG.TXT` trace build
(`-DEXRPC_SERVER_TRACE -DEXRPC_PID_PROBE`) that dumps the LRPC call object and the msiexec process table at
each call; production build ships without it.

**(1) The LRPC client-pid offset is service-level-specific: SP4 +0x8C → Rollup 1 +0x94.**
Update Rollup 1 (KB891861) revises `rpcrt4`, growing the LRPC server-call object header by 8 bytes: the
field the 2026-12-02 fix read at +0x8C (client pid) now sits at **+0x94**, and the server's own pid moved
+0xC0 → +0xC8 in step (the two stay a constant **0x34** apart). The old hard-coded +0x8C read 0x1 (garbage)
→ not-live → the function returned 0x78 → MSI's begin-transaction mapped it to 1627 → threw → **1603** again,
exactly the pre-fix symptom, with no server-side log (fails before logging init). The signature (0x89ABCDEF
@+4) and LRPC type tag (0x2000 @+8) are unchanged across the two service levels.
FIX — baseline-independent, no blind scan: validate the object, then (a) read the client-pid field at a
known offset (+0x94, then +0x8C), accepted only if live; (b) if neither holds, locate this process's own pid
in the object and read the client field at `ownOffset − 0x34`. Both are **direct field reads**, so a stale
object that merely holds some other live pid elsewhere is never mistaken for the client (preserving the
stale-object/`0x78` semantics the custom-action path depends on).

**(2) Out-of-process custom-action servers rejected as "Unknown Process".**
Past begin-transaction, the install reached a DLL custom action (MSXML's `IsPendingReboot`), which MSI 4.5
runs in a sandboxed **custom-action server** — a child `MsiExec.exe -Embedding <cookie>` the installer
spawns. When that child connects back, the installer calls `I_RpcBindingInqLocalClientPID` to confirm the
connector is the child it created; failing that, it logs **"Custom Action Server rejected - Unknown Process"**
and **1719** → 1603. The probe showed why the call returns nothing: that validation query is issued from a
thread whose *current* LRPC call object (via `I_RpcGetCurrentCallHandle`) is **not** the child's call and
carries no client pid at all (unlike Windows XP, where the same query resolves to the child) — so (1)/(2)
above find nothing. The connecting process is nonetheless uniquely recoverable: it is the CA-server child of
*this* installer process. FIX — tier (3): when the call object yields no client, and only in an msiexec
process, return the pid of the live `msiexec.exe` whose parent is this process, read from the **ToolHelp
process snapshot**. Crucially it must NOT `OpenProcess`-liveness-check that child: the validation thread is
**impersonating the install client**, whose token cannot open the SYSTEM-owned CA server for
`PROCESS_QUERY_INFORMATION` (an `OpenProcess` test wrongly rejected the very child being sought); the
snapshot already lists only live processes, so the parent/child + image-name match is both sufficient and
impersonation-safe. With this, the `-Embedding` CA server is admitted, the custom action runs, and the
install finalizes.

Net: a quiet per-machine MSI 4.5 install — handoff → begin-transaction → out-of-process custom actions →
InstallFinalize — now returns 0 on the clean SP4+Rollup1 image. This removes the last MSI-layer blocker for
driving the Office 2010 install. The fix is three tiers in one function, locale- and service-level-
independent, depends only on always-present kernel32/ToolHelp, and is read-only.

---

### Office Source Engine worker self-copy — OSE 0x80070102 / setup error 30088, FIXED (2026-12-03)

With the MSI layer working, Office 2010 `setup.exe` reached the source-caching stage and failed:
`OfficeSetup(...).txt` logs `Cannot start standalone OSE. from D:\OFF\ProPlus.WW\ose.exe. Error code:
0x80070102` (WAIT_TIMEOUT) four times, then `Return code: 30088. Exception caught: UnexpectedError`. The
MSOCache package folders were created but empty — OSE never actually cached. No Dr Watson entry, so ose.exe
was not crashing; it was launched but never signalled `Global\OfficeSourceEngineRunning`, so setup timed out.

DIAGNOSIS (ExCompat COM1 trace build, `-DEXCOMPAT_TRACE`): setup.exe loads ExCompat, is opted-in
(`attach: opted in 0x3`, `spoofed build 0xa28`, `gate: patched BasepIsImageVersionOk`, `cpw-hook: armed`),
and launches ose.exe through the CreateProcessW hook — `cpw: launching child ose.exe 0x1` (0x1 = on the
list → create suspended, inject ExCompat, resume; the inject sequence then logs `QueueUserAPC(LoadLibraryW)
ret 1`). ose.exe in turn **copies itself to a numbered worker and runs that**:
`<pid> ose.exe: cpw: launching child ose00000.exe 0x0` — **0x0 = NOT on the list**, so the hook passes it
through with no injection, and the worker `724 ose00000.exe: DLL_PROCESS_ATTACH` loads ExCompat (via
AppInit) but logs no `attach: opted in` line. The worker therefore runs **unspoofed (Windows 2000, 5.0)**:
it is the real Office Source Engine process, it (or its OS gate / version check) does not come up, the
`OfficeSourceEngineRunning` event is never set, and setup's wait times out → 30088. ose.exe was spoofed; the
copy it actually runs was not.

ROOT CAUSE: the Office Source Engine runs as **numbered self-copies** of ose.exe — `ose00000.exe`,
`ose00001.exe`, … (the suffix increments across runs/retries and with leftover copies). Each needs the same
XP version spoof and loader-gate relaxation as ose.exe, but they cannot each be named in the registry.

FIX (robust, name-independent — `modules/excompat/excompat.c`): a new `ExcDeriveStemName` maps an image base
name of the form `<stem><digits>.exe` back to `<stem>.exe`, and the three registry lookups that drive
ExCompat — `ExcDecideVersion` (per-process version spoof), `ExcHasLoaderRelax` (own loader-gate relax) and
`ExcChildNeedsShim` (the CreateProcessW-hook inject decision) — now try the **stem** after the exact name.
So a single saved entry for `ose.exe` (already present in the Office install compat set) automatically covers
every `oseNNNNN.exe` worker, for the version spoof, the gate relax, AND the injection-on-launch. No per-copy
registry entry, no hard-coded worker name.

VALIDATION: with the robust production ExCompat and **only `ose.exe`** in the compat config (the explicit
`ose0000N.exe` entries removed), the trace shows `ose.exe: cpw: launching child ose00001.exe 0x1` (now
opted-in and injected), OSE caches the source, setup leaves "preparing the necessary files", and the install
proceeds into "Installation Progress — Installing Microsoft Office Professional Plus 2010…" (the MSI
packages, which the ExRpcrt4 fix carries). NOTE: the ExCompat **trace** build is far too slow for the real
install (it opens COM1 per process event) — under it the MSI client↔server step times out as 1719; the
untraced production build does not. Diagnose with the trace build, install with the production build.

UPDATE (2026-12-03, later — the stem-alias was NECESSARY but NOT SUFFICIENT): the real reason the worker
ran unspoofed is that **`ose.exe` imports no user32** (confirmed: its imports are
ADVAPI32/KERNEL32/RPCRT4/VERSION/WINHTTP/WINTRUST/USERENV). AppInit_DLLs only loads the resident into a
process that maps user32, so it never reached `ose.exe` or its worker copies — the resident got in only
through the CreateProcessW hook's **APC injection**, delivered during the child's loader initialisation,
which is a **race**. On the fast production build the APC lands *after* `ose.exe` has already spawned its
worker (and the worker after its own version check), so the worker runs unspoofed and standalone OSE times
out (30088). The trace build only "passed" by accident — its per-event COM1 writes slowed the child enough
for the APC to win. (So the note just above, that the untraced production build "does not" hit 1719, was
wrong: untraced production never reached the MSI phase at all until the race was fixed.)

REAL FIX (`modules/excompat/excompat.c`) — **reliable pre-entry injection**: `ExcInjectExCompatReliable`
hooks the child's PE entry point. It reads the child's image base from its PEB, finds AddressOfEntryPoint,
writes a small position-independent stub into the child, and redirects the entry with a 5-byte near jump to
it. The stub runs as the child's very first user instruction — after the loader has mapped kernel32 (so
LoadLibraryW is callable) but before any image code — loads this DLL (whose DllMain applies the PEB spoof,
the VerifyVersionInfo hook, the loader-gate relax and the CreateProcessW hook), restores the five borrowed
entry bytes and jumps to the real entry. No APC, no timing assumption; register/flag/stack state is
preserved across the LoadLibraryW call (pushad/pushfd … popfd/popad). The hook is applied **only to a child
that does NOT import user32** (`ExcImageImportsUser32`, an import-table scan): a user32 importer is already
covered by AppInit before its entry, so it is left **entirely untouched** — no suspend, no PEB write, no
injection — because disturbing a time-sensitive RPC/COM server (MSI 4.5's custom-action host
`MsiExec.exe -Embedding`) causes its own failures. With this, OSE caches reliably on the **untraced
production** build and the install leaves "preparing the necessary files" into the real MSI package install.

SOLVED (2026-12-03): the install failed later, at the first **deferred DLL custom action**
(`CA_BeginHelpTransaction`) that MSI 4.5 runs in its sandboxed `MsiExec.exe -Embedding` server, with
**Error 1719** ("the Windows Installer Service could not be accessed"). It was **not** an OSE/injection
problem (all three ExCompat strategies — entry-hook, user32 import-check, full pass-through — produced the
identical 1719), nor a missing RPC export: it was a defect in **tier (3)** of `ExRpcrt4`'s
`I_RpcBindingInqLocalClientPID`.

ROOT CAUSE — found by reading the MSI engine's own verbose log (`%temp%\MSI*.LOG`, which is UTF-16; a tiny
`cscript` Unicode grep streams it over COM1). When the engine runs a deferred DLL custom action it spawns a
child "custom action server" (`MsiExec.exe -Embedding`) and, when that child connects back, validates it by
asking `I_RpcBindingInqLocalClientPID` for the connecting pid and comparing it to the pid it spawned. On W2K
the LRPC call object carries no client pid for that connect (tiers (1)/(2) find nothing), so tier (3)
recovers the pid from the process table — but it returned the **highest-pid** msiexec child, on the
assumption "highest pid == most recently created". That assumption is false: Windows recycles pids and does
not hand them out in creation order. An installer keeps **two** CA servers alive at once — a pooled
*Impersonated* server for user-context actions and a separate *Elevated* server for the deferred,
system-context actions — and the newly-spawned Elevated server routinely gets a *lower* pid than the older
pooled one. The engine log shows it exactly:

    Created Custom Action Server with PID 1008 (0x3F0)   [Impersonated, 11:28:41, stays alive/pooled]
    Created Custom Action Server with PID  996 (0x3E4)   [Elevated, 11:28:55 — the deferred BeginTransaction]
    Custom Action Server rejected - Unknown Process
    Note: 1: 1719 2: CA_BeginHelpTransaction.3643236F_... 3: BeginTransaction

Tier (3) returned the stale pooled **1008** instead of the connecting **996** → "Unknown Process" → 1719.
(The rollback's later Elevated server, pid 1012 > 1008, happened to be the highest and so was accepted —
which is why only the deferred path died, and why it looked like a sandbox gap rather than a pid bug.)

FIX — DONE. `ExFindSpawnedMsiexecChildPid` now selects the installer's **youngest msiexec child by creation
time**, read from one `NtQuerySystemInformation(SystemProcessInformation)` snapshot (parent pid, image name
and `CreateTime` all come from the single call). The connecting server is always the newest, because the
installer spawns a server and immediately validates its connection before running anything on it. The
snapshot opens no process, so it still works from the thread that is impersonating the unprivileged install
client — a per-process `OpenProcess(PROCESS_QUERY_INFORMATION)` for the creation time would be denied on the
SYSTEM-owned Elevated server, which is exactly why ToolHelp (name + parent only) was used before and why
creation time could not simply be added to it. The old ToolHelp highest-pid walk is kept only as a fallback
for the (never, on W2K) case that the snapshot cannot be taken. VERIFIED: with the fixed ExRpcrt4 the install
runs **past** `CA_BeginHelpTransaction` into the real file-copy phase (the only interruption was a deliberate
cancel — "Error 25004 user exit", not 1719). See the MSI-4.5 server-install section above.

---

### Mypal 78 (Firefox-78-ESR fork) on Windows 2000 (2026-12-02)

GOAL: run the XP-era Mypal 78 browser on Windows 2000, super-stable, reusing the ExWrapper
machinery.

METHOD — full static import-closure sweep first. `tools/sweep_imports.py` resolves every
*static* import of every shipped Mypal PE (by **name and by ordinal**) against the exact set of
DLLs that will be on the image: the forwarder-augmented system DLLs, the stock W2K DLLs, and
Mypal's own bundled DLLs (xul.dll, mozglue, nss3, the UCRT apiset shims, …). This turns a slow
boot-by-boot hunt into one authoritative gap list.

RESULT — exactly **one** load-blocking gap: `xul.dll` imports `oleaut32` **ordinal 327 by
number**, which W2K does not export (its EAT jumps from `GetVarConversionLocaleSetting` #326 to
`VarDateFromUdate` #330 — 327 is an empty slot). That ordinal is Windows XP's
**`SetOaNoCache`** (see the correction below; it was first taken for `VarDateFromUdateEx`).
Everything else resolves. `xul`'s other oleaut32 ordinals [2,6,8,9,417]
all exist on W2K (417 == `OleCreatePropertyFrame`, present), disproving the earlier guess that
417 was also missing.

FIX — DONE. New `modules/exoleaut/exoleaut.c` (ExOleaut.dll) implements `VarDateFromUdateEx`
genuinely: it is the locale-parameterized spelling of W2K's own `VarDateFromUdate`, and the
UDATE→OLE-DATE conversion is fixed-epoch Gregorian arithmetic that does not depend on the lcid,
so it resolves `oleaut32!VarDateFromUdate` at run time (no static dependency — it is itself a
forwarder target of oleaut32) and delegates, forwarding the `VAR_CALENDAR_*` flags and dropping
only the redundant XP "explicitly Gregorian" bit W2K would reject. `build/augment_oleaut32.sh`
adds an **ordinal-only** forwarder at 327 → `ExOleaut.VarDateFromUdateEx` (name table untouched,
so every by-name hint stays valid). Because **oleaut32 is a KnownDLL**, the augmented copy must
replace `system32\oleaut32.dll` (an app-local `C:\MYPAL\oleaut32.dll` is ignored — confirmed on
the image) and `ExOleaut.dll` is deployed to `system32` too; a reboot rebuilds the KnownDlls
section with 327 present. The replacement is additive only (original code + all 360 named
exports byte-for-byte intact).

CORRECTION (2026-12-08) — ordinal 327 is `SetOaNoCache`. Comparing the export tables of Windows
XP SP3's oleaut32 (5.1.2600.5512) and Windows 2000's (2.40.4522) shows `VarDateFromUdateEx` at
ordinal **319 on both** — Windows 2000 exports it already — and ordinal **327 = `SetOaNoCache`**
on XP (`0x7718e742`: it sets the process-wide "no BSTR cache" flag). Firefox's COM process
runtime calls `::SetOaNoCache()` at start-up, which is why xul.dll imports it. Binding that
parameterless call to a four-parameter stdcall routine makes the callee read four arguments the
caller never passed and pop sixteen bytes it never pushed, leaving the caller's stack pointer
sixteen bytes off. Ordinal 327
now leads to `ExOleaut.SetOaNoCache` (named, at XP's ordinal) with XP's meaning, and the
redundant `VarDateFromUdateEx` copy is gone from ExOleaut; see "Office 2010: SharePoint
Workspace exits with code 2" for the rest of Windows XP's OLE Automation additions that came
with it. An OLEAUT32.DLL that still carries the old forwarder is rebuilt from the pristine file
by `tools/augment_sysrepl_office.py`.

The WebGL / Direct3D path (**inert on W2K**, not a blocker; its CRT part PROVIDED 2026-12-23, see
B11 and E6). The sweep also reports
~20 security-enhanced CRT functions (`sprintf_s`, `wcscpy_s`, `_ftol2`, `__CxxFrameHandler3`, …)
imported from `msvcrt` **only** by `d3dcompiler_47.dll`, and `d3d9.dll` imported
**only** by `libGLESv2.dll`. Both are the ANGLE/WebGL hardware-acceleration path: `libGLESv2`,
`libEGL` and `d3dcompiler_47` are demand-loaded (not statically imported by `mypal.exe`, `xul`,
`mozglue` or `plugin-container`), and the whole path needs Direct3D 9. So these imports are
never resolved at start-up and never during ordinary browsing; Mypal falls back to software
rendering exactly as on any machine without a usable D3D9. Since 2026-12-14 Windows 2000 with
ExWrapper and the user's XP SP3 media has Windows XP's own `d3d9.dll` ("Direct3D 9 on Windows
2000"), which satisfies `libGLESv2.dll`'s import; what still stands between Mypal and WebGL is
`d3dcompiler_47.dll`'s CRT imports (WebGL on Windows 2000 has not been tried). Those are now
provided: the `*_s` functions, `_ftol2` and the C++ / EH4 handlers are Windows Vista's code in
ExMsvcrt, forwarded from the augmented msvcrt (B11, E6). They are Vista's additions, not XP's:
on Windows XP SP3 this d3dcompiler_47.dll does not load at all (LoadLibrary: ERROR_PROC_NOT_FOUND,
"strnlen could not be located in msvcrt.dll"), which is why Mypal also ships D3DCompiler_43.dll.
On Windows 2000 it loads and compiles (lab check, 2026-12-23, on a copy of the machine
acceptance #106 left, with the copy Mypal and Steam's web helper ship): a vs_4_0 shader with a
loop and sin(), a ps_2_0 shader with a texture read and constants, the vs_2_0 form of the first
(its sin() expanded with the D3DSINCOSCONST constants), each listed by the compiler's own
D3DDisassemble as written, float literals included ("def c0, 0.100000001, 0.200000003,
0.300000012, 0", "-1.55009923e-006"); a syntax error and an unknown target answered with the
compiler's messages (E_FAIL with X3000; 0x8876086C with X3506); the same bytecode on every run.

Also delay-load only (never load-blocking): `api-ms-win-core-winrt-*` (WinRT — absent on W2K,
guarded by Gecko and never called).

RUNTIME PROGRESS (same session). With ordinal 327 resolved, `ExSpoof` launches `mypal.exe`
spoofed as XP SP3, `xul.dll` binds, and **Gecko's JavaScript engine runs** (confirmed on COM2:
chrome JS from `DeferredTask.jsm`, `AddonManager.jsm`, etc.) — the ordinal-327 dialog is gone.
The first launch then shut down cleanly (`mypal-exit=0`) with no window, because the deployment
was initially only the flat top-level files: COM2 showed `addons.xpi … List of valid built-in
add-ons could not be parsed … NS_ERROR_FILE_NOT_FOUND` and `SessionStoreFunctions.jsm …
NS_ERROR_FILE_NOT_FOUND`, i.e. the **browser application resources were missing**. Mypal keeps
them in subdirectories (`browser\omni.ja` above all), which the non-recursive `fatdeploy_mypal.py`
never copied. This is a deployment-completeness issue, not a shim gap — fixed by the recursive
`tools/fatdeploy_tree.py` (browser/, defaults/pref/, fonts/, browser/VisualElements/), each file
verified byte-for-byte on the image. (The "Unable to arm timer, the object has been finalized"
spam is a *symptom* of that early clean shutdown — DeferredTask arming timers while the profile
is already tearing down — not an independent timer-subsystem fault.)

NEXT CRASH (with the full tree deployed): a `0xC0000005` access violation in Windows 2000's own
**crypt32.dll**, captured by a Dr. Watson post-mortem (`user.dmp` + `drwtsn32.log` under
`…\All Users\Documents\DrWatson`). The faulting thread's stack is unambiguous:

```
crypt32!CertRDNValueToStrW        <- FAULT: mov eax,[eax+4], eax = wild pointer 0x96d18d9f
crypt32!CertEnumCTLsInStore
crypt32!CertGetCertificateChain
xul.dll (0x64B48495 …)            <- Gecko calls into the Windows cert store
```

i.e. Gecko asks Windows 2000's crypt32 to build a certificate chain, and crypt32's
certificate-trust-list enumeration walks a wild pointer and faults. A second thread in the same
dump is in mozglue's `DllBlocklist_CheckStatus`, which points at the trigger: Gecko's
module-signature / OS-certificate-store features (the telemetry "untrusted modules" ping
Authenticode-verifies every loaded DLL — including the unsigned ExWrapper shim modules — through
the OS; `security.enterprise_roots` imports the Windows root store). Both go through
`CertGetCertificateChain`, which is broken on W2K.

This is a Windows-2000/crypt32 defect, not a shim gap, and crypt32 is an OS binary we do not
patch. The correct fix is configuration: keep Gecko on its own crypto stack — **NSS**, with the
`nssckbi` built-in root store, which validates TLS/certificates correctly on W2K — and turn off
the optional features that reach into the Windows cert store. Deployed as an app-wide autoconfig
(`C:\MYPAL\mozilla.cfg` + `defaults\pref\autoconfig.js`): `security.enterprise_roots.enabled`,
`security.osclientcerts.autoload`, the telemetry/untrusted-modules pings, and the background
signed-content network services (Normandy, blocklist, SafeBrowsing, captive-portal) all off.
No ExWrapper function and no OS binary is involved. (If a residual crypt32 path remained, the
genuine shim alternative would be an ExCrypt32 wrapper over `CertGetCertificateChain`; the
config route is preferred because Gecko should use NSS on this platform regardless.)

RESULT — **Mypal 78 runs on Windows 2000 with a working browser window.** With the autoconfig in
place the crypt32 access violation is gone, `mypal.exe` stays alive (no `mypal-exit`), and the
**New Tab page renders fully** (the Search-the-Web box and the Top Sites tiles with their
favicons), with the normal Firefox-78 chrome — tab bar, back/forward/reload/home, the address
bar and the hamburger menu — and a "Mypal" button on the taskbar. So the whole path works:
ExSpoof launches + XP-SP3-spoofs the process, the loader binds every import (ordinal 327 via
ExOleaut), Gecko initializes, the browser application loads from `browser\omni.ja`, and the UI
paints. The VM has no NIC, so only local/chrome pages render (no live web page load), but the
engine, layout and image decoding are all exercised by the New Tab page.

PROFILE — created and persistent (verified on the image). Gecko builds a full per-install
profile under `…\Administrator\Application Data\Mypal68\Profiles\cweadhpa.default-default`:
`prefs.js`, the NSS databases `cert9.db`/`key4.db`/`pkcs11.txt` (so NSS, the crypto path we kept
Gecko on, is initialized and working), the SQLite stores `places.sqlite` / `favicons.sqlite` /
`cookies.sqlite` / `permissions.sqlite` / `content-prefs.sqlite` (so the bundled SQLite engine
runs on W2K), `extensions.json`, `search.json.mozlz4`, `compatibility.ini`, and `xulstore.json`.
`profiles.ini` + `installs.ini` are written with the dedicated-profile-per-install scheme. The
repeated `XULStore.jsm: Can't find profile directory` is therefore a benign startup-race log line
(the profile and `xulstore.json` do get created); it does not stop the browser, which runs and
renders. Persisted window geometry may be imperfect, but the profile itself persists across runs.

### Windows File Protection (WFP/SFC) on a CLEAN W2K SP4 image — the real fight, and how the installer wins it (2026-12-02)

An earlier note in this file said "System File Protection does not guard the result on this
image." That was true only of the *polluted* test images used earlier. On a **freshly installed,
clean Windows 2000 SP4** image, WFP is fully active and is the single biggest obstacle to landing
the forwarder-augmented KnownDLLs. End-to-end testing on a clean image (installed from ISO, key
DDTPV-…, + Rollup 1) nailed the whole mechanism down:

**What WFP does.** When any protected system file in `system32` changes, the WFP watcher thread
(running inside **winlogon**) restores a stock copy — silently at boot, or with the "insert your
Service Pack 4 CD" dialog interactively. Its restore sources, in order: `system32\dllcache`, then
the install `SourcePath` / `ServicePackSourcePath`, then **`%windir%\Driver Cache\i386`** (which on
SP4 holds loose stock `kernel32.dll`/`ntdll.dll` **and** `sp4.cab`), then the CD. Breaking the
registry source paths is NOT enough — the Driver Cache + sp4.cab is the real reservoir, so
whack-a-mole on sources does not work.

**Why `SFCDisable=0xFFFFFF9D` does NOT work on W2K.** That value disables WFP on **Windows XP**
only (where it is read by sfc_os.dll). On Windows 2000 SP4 it is ignored (a kernel debugger is
required for the registry switch), proven directly: after setting it and rebooting, WFP still
raised its dialog. `SFCScan=0` is set as harmless belt-and-suspenders but is not sufficient either.

**The mechanism that DOES work — live rename-aside under an SfcFileException** (the approach proven
by the sibling UMDF-W2K installer, `install_file_robust`): replace the file **in the live session**,
not via a boot-time pending rename. For an in-use/mapped DLL:
  1. `SfcFileException(0, path, -1)` — tell the running WFP watcher (via its RPC server in winlogon)
     to accept changes to this one file. **Critical gotcha:** on W2K `sfc.dll` these entry points
     are exported **by ordinal only, with no name**, so `GetProcAddress(sfc,"SfcFileException")`
     returns NULL and silently no-ops. Resolve them by ordinal (verified against the W2K sfc.dll
     export table + disassembly — arg counts confirm them):
        - **ordinal 5 = SfcFileException**            (3 args: RpcHandle, FileName, ExpectedChanges; `ret 0xC`)
        - **ordinal 2 = SfcTerminateWatcherThread**   (0 args)
  2. Clear read-only/system attributes.
  3. Direct `CopyFileW` — lands at once if the file is not in use.
  4. If in use: `MoveFileExW(dst → dst.exwold, REPLACE)` renames the live/mapped file aside on the
     same volume (NTFS allows renaming an open image; running processes keep using the already-mapped
     copy), freeing the real path so the augmented DLL can be `CopyFileW`'d straight into it NOW.
     The displaced original is queued for reboot-delete. Also refresh `system32\dllcache\<dll>`.
  5. A reboot is still required: the augmented file becomes the mapped image at the next boot, when
     smss rebuilds the `\KnownDlls` section from it.
Note `SfcTerminateWatcherThread` must run **inside winlogon** to stop the watcher; calling it from
the installer process does nothing (the watcher lives in another process), so the real worker is
the per-file `SfcFileException`.

**Result on a clean image:** 14 of the 15 augmented system DLLs land and survive the reboot
(user32/advapi32/rpcrt4/oleaut32/shell32/… all augmented on disk; msi.dll → 4.5; msiexec → 4.5),
and comptest resolves XP-era APIs as `[NATIVE]` (GetSystemWindowsDirectoryW/A, SystemFunction036,
RtlCaptureStackBackTrace, Safer*), i.e. the augmented **kernel32 is live in memory**.

**The one holdout — ntdll.dll — and WHY it is the hardest file on W2K.**
  - `smss.exe`, the native process that both applies `PendingFileRenameOperations` AND builds the
    `\KnownDlls` sections at boot, **itself runs on ntdll.dll**. So at boot it cannot replace its own
    in-use ntdll → the boot-time pending-rename for ntdll fails.
  - `kernel32` is NOT used by smss, so its pending-rename applies before KnownDlls are built →
    the kernel32 KnownDLL section ends up augmented even though WFP later reverts the on-disk copy.
  - WFP hard-protects ntdll even against `SfcFileException`, so the live rename-aside loses the
    restore race specifically for ntdll (WFP restores the in-use stock ntdll before the CopyFileW).
  - ntdll is exactly what the 4.5 Windows Installer needs (`RtlRandomEx`), so ntdll is the last
    thing blocking a clean boot once the other 14 are in place.

**Deferred — finishing ntdll.** Two viable, rules-compliant paths (one disk, one in-memory):
  (A) a tiny **native-subsystem `BootExecute` helper** (ntdll-only imports, listed in
      `Session Manager\BootExecute`) that copies the augmented ntdll/kernel32 over the system files
      *before* `SmpInitializeKnownDlls`, so smss maps the augmented ntdll section; WFP cannot revert
      an in-use ntdll, so it sticks and self-heals every boot; or
  (B) **in-memory forwarding via the ExCompat resident** — resolve `RtlRandomEx` & the other XP
      ntdll exports from `ExNtdll` without replacing ntdll, which needs an early loader hook since
      ntdll imports are bound before the resident's AppInit DLL loads.

### SOLVED — the trusted-catalog path: ALL 15 augmented DLLs (incl. ntdll + kernel32) survive WFP (2026-12-03)

The clean, rules-compliant path that finally lands **every** augmented system DLL — ntdll and
kernel32 included — is to make WFP **accept** the augmented files instead of fighting its restore
race. WFP accepts any protected file whose Authenticode hash appears in an **installed, trusted
catalog**. The installer now ships and registers such a catalog (`exwrap.cat`, 20 members: the 15
system DLLs + the 5 MSI 4.5 binaries), and WFP leaves the augmented files alone — the on-disk
`ntdll.dll` is **508,416** bytes and `kernel32.dll` **722,944** bytes *after a reboot*, surviving
WFP's boot scan, with MSI 4.5 live and `msiexec` starting with no `RtlRandomEx` error.

This supersedes the `SfcFileException` rename-aside race for ntdll/kernel32: with a trusted catalog
WFP never tries to restore them, so the ntdll "holdout" above is no longer deferred.

**How WFP consults a catalog (W2K).** On a change it computes the file's Authenticode SHA-1,
`CryptCATAdminEnumCatalogFromHash` finds a catalog carrying that hash, and the catalog's own
signature is verified through the catalog policy provider (mscat32/softpub). Hash present + catalog
trusted ⇒ accept; otherwise restore from dllcache / Driver Cache / sp4.cab.

**Building the catalog (`build/make_catalog.py`) — the hard-won W2K format details:**
  - The CTL sits **directly** inside the SignedData `encapContentInfo [0]` (content-type OID
    `1.3.6.1.4.1.311.10.1`), **not** wrapped in an OCTET STRING as generic CMS would encode it.
  - `messageDigest` signed-attribute = **SHA-1 of the CTL SEQUENCE's INNER content** (the bytes
    *inside* the SEQUENCE, excluding its own `30 LL` tag+length header), **not** SHA-1 of the whole
    CTL element. Verified against Microsoft's `sp5.cat` (its messageDigest equals SHA1(CTL-inner)).
  - The signer needs **four** DER-sorted signed attributes, exactly as a Microsoft catalog carries:
    contentType (CTL OID), SpcStatementType (`…2.1.11` → individualCodeSigning `…2.1.21`),
    messageDigest, SpcSpOpusInfo (`…2.1.12`). The signature is computed over the attributes re-tagged
    as a SET (`0x31`), RSA-PKCS1v15-SHA1. (`sp5.cat`'s own signature verifies under this exact rule.)
  - Authenticode PE hash excludes OptionalHeader.CheckSum (4 bytes) and the Certificate-Table
    data-dir entry (8 bytes, index 4) + the attribute-cert table; W2K computes the identical hash.

**ROOT CAUSE of the long `TRUST_E_NOSIGNATURE` (0x800B0100) saga — and the fix.** With all of the
above correct, the catalog's *file*-mode `WinVerifyTrust` and a raw `CryptMsgControl` signature
verify both PASSED on the guest (signature cryptographically valid, signer cert present in ROOT,
generic chain `dwErrorStatus = 0`), yet the catalog-**member** verify WFP uses still returned
`TRUST_E_NOSIGNATURE`. The cause was the **certificate shape**: a single **self-signed CA used
directly as the catalog signer**. Windows' Authenticode catalog policy wants the signer to be an
**end-entity** certificate that chains **up** to a trusted root — exactly like a real catalog, whose
"Microsoft Windows 2000 Publisher" signer chains to the "Microsoft Root Authority". A lone
self-signed cert that is simultaneously signer *and* root passes a generic chain build but is
rejected by the catalog policy as NOSIGNATURE.

FIX — a **two-tier PKI** (`build/make_w2k_cert.py`): a self-signed **Root CA** (CA:TRUE, installed
into the machine **ROOT** store) plus an **end-entity signer** (CA:FALSE, EKU codeSigning, issued by
the root). The catalog is signed with the end-entity key and embeds **both** certs so the verifier
builds end-entity → root. Two more W2K-specific cert rules the same file enforces, each independently
capable of causing NOSIGNATURE:
  - **Validity must be UTCTime with both bounds < 2050.** W2K-era CryptoAPI predates RFC 5280's
    GeneralizedTime-for-post-2049 rule; a GeneralizedTime notAfter can make W2K misparse the validity
    and report the signature as *absent*. We emit `000101000000Z … 491231235959Z`.
  - **notBefore far in the past.** The catalog carries no signingTime/RFC-3161 timestamp, so the
    signer cert is validated against the **live guest clock**; a notBefore of "now" is "not yet
    valid" on any guest whose clock trails the host (normal under `-rtc base=localtime` across a TZ).
  - Cert is SHA1-RSA, 2048-bit, PrintableString DN (W2K-era certs do not use UTF8String). The modern
    `cryptography` lib refuses to *issue* a SHA-1 cert, so the DER is hand-assembled and the TBS is
    signed with a raw PKCS#1-v1.5/SHA-1 signature.

**Installer wiring (`modules/exsetupgui/exwrapsetup.c`).** `InstallWfpTrust()` runs first in Step 2:
`InstallTrustRoot()` adds the **root** cert to LM\ROOT via crypt32
`CertAddEncodedCertificateToStore(…REPLACE_EXISTING)` (registry-blob fallback); `InstallCatalog()`
stages `exwrap.cat` **outside** CatRoot (in the install dir) and registers it with
`CryptCATAdminAddCatalog(hCatAdmin, stagePath, L"exwrap.cat", 0)` — staging outside CatRoot is
essential, since passing an in-CatRoot path as the source makes AddCatalog a no-op (source == dest).
A new **`/trustonly`** command-line mode installs just the root+catalog (no DLL replacement, no
restart) for isolated diagnosis.

**Diagnostics added** (`modules/exsetupgui/`): `catverify.c` reports, for one file, Windows'
computed hash, whether a catalog carries it, the catalog-**member** verify result, and a
catalog-**file** verify result (to separate "signature rejected" from "chain untrusted").
`catq.c` decodes the catalog with crypt32 directly and reports: content type, signer count, a raw
`CryptMsgControl(VERIFY_SIGNATURE)` result, ROOT-store presence of the signer cert, and
`CertGetCertificateChain` `dwErrorStatus` — this is the tool that proved the signature/chain were
fine and isolated the fault to the self-signed-signer cert shape.

**Host tooling note.** When no vfat driver / mtools are available, `vm/fat32tool.py` is a
dependency-free FAT32 reader/writer (LFN-aware) used to drop updated binaries into the FAT payload
image offline.

## FIXED (design): the shipped system DLLs carried one language and one update level -- the installer now augments the machine's own (2026-12-08)

**Finding.** The 18 augmented system DLLs in the package (`build/sysrepl_rollup1/` ->
`sysrepl\`) are built from ONE Windows 2000 installation's files -- the build machine's
(the test lab's: US English, SP4 + Rollup 1). Their resources are that installation's:
every one of them carries language 0x409 only -- shell32 (106 dialogs, 56 menus, 134 string
tables: Explorer's whole interface), user32 (the system menu, MessageBox's buttons, 7 menus),
kernel32 and ntdll (the system message tables behind FormatMessage), ole32, shlwapi, crypt32
(OID names), advapi32, iphlpapi. And the installer replaces the machine's files with them
unconditionally (`ReplaceSystemDll`: back up, then swap; no version or language check).
Consequences on a machine that is not the build machine's twin:
  * a **localized Windows 2000** (German, French, Japanese, ...) gets English system
    resources -- Explorer's menus and dialogs, the system menu, message-box buttons and
    system error texts turn English: contrary to the rule that ExWrapper supports every
    Windows 2000 language;
  * a machine with **updates after Rollup 1** (Windows Update ran until July 2010; Internet
    Explorer 6 SP1 brings shlwapi 6.0) gets its newer files replaced by the Rollup 1 builds --
    their fixes are lost, and components built against the newer DLL (IE 6's browseui /
    shdocvw against shlwapi 6.0) may no longer load.

**What ExWrapper should do instead (the design to implement): augment the machine's own
files at install time.** Every change the build makes is a deterministic edit of the export
table (forwarders by name, forwarders pinned at XP's ordinals, redirects that keep the
genuine routine at an ordinal-only alias, names for ordinal-only functions) plus the loader
fix-ups (`tools/extend_pe_exports.py`): the installer can make the same edits to the DLL it
finds -- whatever its language and update level -- from a recipe the package carries, so the
result keeps the machine's own code and resources. What that needs:
  1. the recipe: generated at build time from the build's augmented DLLs against their
     pristine originals (every added name / ordinal / forwarder / alias), shipped in the package;
  2. the export-table editor in the installer (C, no CRT -- the port of extend_pe_exports.py),
     with the checks a different base requires: a name the machine's DLL already exports
     natively keeps its native code (unless it is a redirect), a pinned ordinal already
     taken falls back to an unpinned one, a redirect's original must exist;
  3. Windows File Protection trust for files whose hashes are only known on the machine: a
     catalog built and signed at install time with a key made for that one installation
     (the certificate goes into the machine's root store, the private key is never stored).
Until then, the package is correct only for the language and update level it was built
from; building it from the machine's own files (as `build/sysrepl_rollup1/PLACEHOLDER.txt`
describes) is the way to use it on another language edition.

**Progress (2026-12-08).** Steps 1 and 2 exist, held to the build by a host test:
  * `tools/sysdll_recipe.py PRISTINE_DIR AUGMENTED_DIR [OUT]` derives the recipe by comparing
    each augmented DLL with its pristine original. On the current set it first proves that the
    build's changes ARE only export-table edits -- all 18 DLLs keep every original section
    byte-for-byte -- and describes them in 358 lines: 199 forwarders (pinned where the
    ordinal matters, e.g. crypt32 1131/1132/1218/1219, the Cred* family at advapi32
    1002-1018), 61 redirects and the 61 aliases that keep their originals reachable.
  * `modules/exsetupgui/exaugment.c` (+ `.h`) applies a recipe to a DLL image: portable C
    without a C runtime or allocations (static tables), the same edit as
    `tools/extend_pe_exports.py` (one appended `.exfwd` section, sorted name table, original
    forwarder strings carried along, a bound-import table in the header slack dropped, time
    stamp +1, checksum), with the install-time rules above (a name the DLL already exports
    keeps its native code; a taken ordinal moves an "any" forwarder and fails a pin or an
    alias, which leaves that DLL unaugmented).
  * `test/host/exaugment_hosttest.py` (ASan + UBSan, 32-bit): applied to the 18 pristine
    Rollup 1 DLLs, the result exports exactly what the build's augmented DLL exports --
    every name, ordinal, forwarder string and code address -- with every original section
    byte-identical, the checksum Microsoft's tools compute (pefile's `generate_checksum`
    disagrees with Microsoft's own stored values for six of the originals; the test's
    reference reproduces all of them) and the time stamp bumped; the install-time rules on
    edited recipes; 300 truncated or damaged images without a crash or a sanitizer finding.
    160 checks, 0 failures.
  * Step 3, the catalog: `modules/exsetupgui/excatalog.c` (+ `.h`), portable C without a C
    runtime or allocations, builds what `build/make_catalog.py` and `build/catsign/` make at
    build time -- the Authenticode SHA-1 of each member file (the file without its CheckSum
    field, its certificate-table directory entry and any attribute certificates), the root and
    signer certificates laid out like build/catsign's (root CA:TRUE, critical, with
    keyCertSign + cRLSign; signer CA:FALSE, critical, with digitalSignature and the
    code-signing extended key usage; subject and authority key identifiers; valid 1 January
    2000 to 31 December 2049, so a wrong clock never invalidates them), and the catalog: a
    CTL of the members' hashes with Windows 2000's OSAttr "2:5.0" in a PKCS#7 SignedData with
    the Authenticode signed attributes. It only lays out DER and computes digests; the RSA
    signatures come through a callback (CryptoAPI with keys made for the one installation, in
    the installer). `test/host/excatalog_hosttest.py` (ASan + UBSan, 32-bit): the hashes of
    every pristine, augmented and MSI 4.5 file at hand equal make_catalog.py's (validated
    there against Microsoft's sp5.cat); with freshly generated keys both certificates parse,
    chain and carry exactly the names, validity and extensions above, and the catalog is
    byte-identical to what make_catalog.py writes from the same certificates, key, files,
    GUID, identifier and time (`make_catalog.py --check` accepts it); with the build's own
    signing keys (present only on the build host, never in git) the certificates are
    byte-identical to `build/catsign/exwrap_root_cert.der` and `exwrap_cert.der`. 63 checks,
    0 failures.

**Step 4, the installer (2026-12-08): implemented and validated.** The package no longer carries
any system DLL: `build/sysdlls.recipe` (in git, written by `tools/sysdll_recipe.py`; 18 DLL
blocks, 199 forwarders, 61 redirects, 61 aliases) goes into its `sysaug\` folder, and
`build/assemble_package.sh` checks the committed recipe against the build's augmented DLLs and
their originals whenever both are on the build host. `ExWrapperSetup.exe` (Section 10d of
`exwrapsetup.c`), Step 2:
  1. For each DLL the recipe names, the machine's own original -- the system32 file when it is
     Windows' own (it then becomes, or replaces, the backup the uninstaller restores, so a file
     Windows Update made newer is the one kept), or the backup when system32 holds an earlier
     ExWrapper augmentation (`ExAugmentIsAugmented`: the `.exfwd` section; `ExAugmentApply`
     refuses an augmented image outright, `EXA_ALREADY_AUGMENTED`) -- is augmented in memory
     and staged in `%ProgramFiles%\ExWrapper\sysaug`, with its Authenticode hash.
  2. `exlocaltrust.c` makes this installation's trust: two 2048-bit RSA key pairs from CryptoAPI
     (`CryptAcquireContext(CRYPT_VERIFYCONTEXT)` + `CryptGenKey`: ephemeral keys, never in a key
     container or on disk; tried in order: Enhanced provider signature key, Enhanced exchange
     key, Base signature key), the root and signer certificates and the catalog of the staged
     hashes (excatalog.c), each signature from `CryptSignHash` (HP_HASHVAL, little-endian, turned
     around) checked with the public key before use; the contexts are released right after, so
     nothing can ever sign with that root again. The root goes into the machine's ROOT store
     (its thumbprint into `HKLM\SOFTWARE\ExWrapper\SysAugRoot`; an upgrade removes the previous
     installation's root once the new one is in), the catalog into the catalog store as
     `exwrapsys.cat`. The build's own embedded catalog (`exwrap.cat`, re-signed at build time)
     now lists only the Windows Installer 4.5 binaries.
  3. Each staged DLL replaces the system32 file through the unchanged `ReplaceSystemDll` (WFP
     cache, live rename-aside or boot-time swap) -- only with that trust in place: without it a
     protected file would be "restored" from a cache copy WFP does not accept either, and Windows
     would ask for its CD. A DLL that cannot be augmented keeps Windows' own file (an earlier
     ExWrapper augmentation of it is replaced by the original); the reasons go to
     `%ProgramFiles%\ExWrapper\wfptrust.log`. The uninstaller also removes `exwrapsys.cat`, the
     recorded root and the staged copies.
  * **A latent defect corrected on the way:** `SchedulePendingReplaceAside` (the boot-time swap of
    a locked KnownDLL: rename aside, move the staged file in, delete the aside copy) queued its
    three operations again when the installer ran a second time before the restart -- and at
    boot the second "rename aside" + "delete" would have removed the kernel32.dll or ntdll.dll
    the first had just moved in: a system that no longer starts. Both restart-time moves now
    look in `PendingFileRenameOperations` first (`PendingRenameQueuedFrom`) and, when theirs is
    already queued, only refresh the staged file. (2026-12-25: the same three operations worked
    through twice by a boot that crashed did remove a user's rpcrt4.dll; the three-step swap is
    gone since -- `PrepareSystemFile` / `CommitSystemFile` replace the set live, B42.)
  * Host tests: `exaugment_hosttest.py` 197/0 (augmentations recognised, refused twice),
    `excatalog_hosttest.py` 63/0, `exlocaltrust_hosttest.py` 45/0 (the CryptoAPI glue over a
    stand-in that writes Windows 2000's PUBLICKEYBLOB and little-endian signatures: the catalog
    is byte-identical to make_catalog.py's from the same keys and inputs; the three key sources
    in order; every context, key and hash released; no trust at all, and the reason, when no
    2048-bit key can be made or a signature does not verify).
  * **Upgrade acceptance run #19 (2026-12-08):** the installer augmented all 18 DLLs of the lab
    machine from its backed-up originals ("Windows File Protection trust (this computer's system
    DLLs) ... Done", keys from the Enhanced provider's signature keys), and after the restart
    system32 holds exactly the 18 copies it made (`GAES3-SYSAUG-COUNT 18`, no
    `GAES3-SYSDLL-DIFFERS`: WFP accepted every one under the installation's own root);
    AESPROV 20/20, FILECOPY 15/15, CRYPT32 26/26, OLEI8 6384/6384, 9 of 10 applications start,
    OneNote closes cleanly -- the same results as with the shipped DLLs.
  * The uninstaller now puts Windows' originals back into WFP's own cache (`system32\dllcache`)
    as well as into system32 -- and, as the first uninstall check showed, it did not actually
    put them back into system32 at all before; see the next section. A fresh (non-upgrade)
    installation takes the same path with system32's own files as the originals; the
    acceptance runs exercise the upgrade.

## FIXED: an upgrade mixed new and earlier modules before its restart (2026-12-23)
**Symptom:** acceptance run #100 (an upgrade of the Office 2010 machine, whose ExWrapper dated from 2026-12-21):
"Windows File Protection trust (this computer's system DLLs) ... Failed", and with it every augmented system DLL --
the machine kept the earlier augmentation (the first suite that needs this version's, CRYPT32, failed 6 of 11; the run
was stopped there). The installer's log:
"no CryptoAPI provider could make a 2048-bit RSA key pair" -- CryptAcquireContextW answered NTE_PROVIDER_DLL_FAIL
for the Enhanced and the Base provider alike (the installer now logs each provider's failing step and error).

**Cause.** The installer put each module in place at once (the earlier file renamed aside, the new one renamed into
its name), while the earlier modules stayed loaded in every running process -- the installer's own among them, for
the augmented system DLLs forward into them. A process that loaded a module for the first time after the copy got
the new file next to the earlier ExCore it already held. The new ExCrypt imports ExCoreGuardedCall, which the
2026-12-21 ExCore did not export; crypt32's CryptProtectData forwards to ExCrypt, and the CryptoAPI providers
(rsaenh.dll, rsabase.dll) import it -- so in the installer, after the module copy, no provider could load. (The same
run also showed the new ExSetup refused outright -- "Entry Point Not Found: CryptCATAdminRemoveCatalog in
wintrust.dll" -- because it imported a name only the new augmentation gives wintrust.)

**Fix.**
* `modules/exsetupgui/exwrapsetup.c` (`ReplaceModuleAtRestart`): on an upgrade a module that replaces an earlier copy
  takes its place at the restart, all of them together and before any process starts, as the augmented system DLLs
  do -- staged as `<module>.new` beside the earlier one, the swap queued for the restart (which the uninstall waits
  for, as for every install swap). Until then every process keeps one consistent set. A module no earlier ExWrapper
  installed is copied at once, and one that already holds the package's bytes is left as it is.
* No module or program imports a name ExWrapper adds to a system DLL: ExSetup looks up wintrust's
  CryptCATAdminRemoveCatalog when first needed (ExTrust's own export as the second place to look), ExWerFault
  Windows Vista's GetApplicationRecoveryCallback / GetApplicationRestartSettings (kernel32's, then ExKernel's).
  `tools/check_module_imports.py`, run by `build/assemble_package.sh`, holds every module and program of the
  package to the exports of Windows 2000's own system DLLs and stops the assembly otherwise.
* **Validation:** the package installed over the master image of run #100 -- the run's failure reproduced first
  (with a probe: the new ExSetup's "Entry Point Not Found" before the fix) --: the installation's root and catalog
  made ("keys: Enhanced provider, signature key"), the setup's exit code 0; then acceptance run #101 (below, in
  HANDOFF/STATUS.md).

## FIXED: the uninstall left a Windows that no longer started (2026-12-08)

**Symptom.** The first uninstall check (`harness/run-uninstall-check.sh`, on a copy of the
machine upgrade run #19 left): the uninstaller reported "ExWrapper was removed. Please restart
to finish.", Windows restarted -- and never started again. Every boot ended in STOP 0x4C
(FATAL_UNHANDLED_HARD_ERROR) with `c000021a` (caught with gdb at `KeBugCheckEx`).

**What the image showed** (read offline: `dissect.ntfs` for the file system, `python-registry`
for the hives):
  * all 18 augmented DLLs were still in system32 -- `kernel32.dll` still forwarding into an
    `ExKernel.dll` that the same restart had deleted, like every other module -- so no Win32
    process could start (winlogon, hence `c000021a`);
  * the backups folder was gone. The MFT says how: every backup's file record was freed while
    still in the backups folder (its `$FILE_NAME` still names that folder as parent), and the
    records' `$LogFile` sequence numbers put all of them in one run at the boot, in the order
    the uninstaller had queued them. The boot DELETED the backups instead of moving them into
    system32;
  * lsass's `Authentication Packages` still listed `ExW2kSvc`, whose DLL was gone -- not what
    stopped Windows (Windows 2000's lsasrv skips a package it cannot load: `SpmpLoadPackages`
    counts the packages that load and fails only when none does), but a dangling registration;
    `HKLM\SOFTWARE\ExWrapper` was still there (Windows 2000's `RegDeleteKey` refuses a key
    with subkeys, and the resident keeps its per-program settings in `AppCompat` and
    `LoaderRelax` below it); `Winlogon\SFCDisable` still held the `0xFFFFFF9D` the install
    had written.

**Root cause -- reverse engineered from Windows 2000's `smss.exe` (5.0.2195,
`SmpProcessFileRenames` and its registry configuration table).** Before it works through
`PendingFileRenameOperations`, the Session Manager loads Windows File Protection's list of
protected files (`sfcfiles.dll!SfcGetFiles`, expanded to NT paths) and checks every queued
operation against it. An operation whose source or target is a protected file is not carried
out -- and when it is the TARGET that is protected, smss opens the SOURCE and deletes it
(`FileDispositionInformation`). The one override is
`HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\AllowProtectedRenames`, a REG_DWORD
whose nonzero value turns the check off; smss reads it with `RTL_QUERY_REGISTRY_DELETE`, so it
holds for exactly one boot. (An entry whose source or target starts with `@` also skips the
check.) The uninstaller had queued `backups\<file> -> !system32\<file>` for every file it
restores, and every one of them -- the 18 DLLs and the Windows Installer files, `kernel32.dll`,
`ntdll.dll`, `msi.dll` -- is on the protected list: smss deleted every backup.

It also explains an old note in the installer: "an otherwise-correct boot-time swap reverts to
stock after the first reboot" had been blamed on WFP and answered by writing
`SFCDisable = 0xFFFFFF9D` and `SFCScan = 0`. It was smss refusing the swap. And on Windows 2000
SP4 the switch never did anything useful: `sfc.dll` 5.0.2195.6673 maps `0xFFFFFF9D` to `1`,
which disables WFP only while a kernel debugger is attached.

**Fix.**
  * **The uninstall is the install's mirror image: put Windows' files back first, remove
    ExWrapper's only after.** (1) Stage Windows' own copy of every file the install replaced
    beside its system32 target -- the only step that needs disk space; when it fails nothing
    has changed and ExWrapper stays installed ("Some of Windows' own system files could not be
    put back, so ExWrapper was left in place and Windows will still start...", in all 15
    languages); (2) shortcuts, the resident, the services, the LSA package; (3) WFP's cache,
    then system32, **live**: the current file renamed aside, the staged file renamed into its
    name -- NTFS lets a mapped image be renamed, so this works for `kernel32.dll` and
    `ntdll.dll`, exactly as the install puts the augmented ones in; (4) only then the modules,
    the WMI server, the side-by-side assemblies and Windows XP system files, the WFP trust, the
    staged augmented copies, the install record (with its subkeys) and the install folder. The
    restart that follows only deletes ExWrapper's own, unprotected files.
  * **The replacement primitive is transactional.** `CopyOne` used to rename the live file aside
    BEFORE copying the new one in: a copy that then failed (a full disk) left system32 without
    the file -- for `kernel32.dll` an unbootable Windows, the displaced file already queued for
    deletion. Now `StageReplacement` copies the new file beside its target (`<file>.exnew`;
    nothing changes when it fails) and `CommitReplacement` only renames; should the rename in
    fail, the displaced file is renamed straight back.
  * **Every restart-time move that names a protected file sets `AllowProtectedRenames`**
    (`AllowProtectedBootRenames`) -- the last-resort swap of a file that cannot even be renamed,
    and the install's cache-deferred rename-aside -- as Microsoft's own update installer does.
  * `ExUninstallServiceAccountHost` (run by `ExSvcHost /uninstall`) takes `ExW2kSvc` back out of
    lsass's list: `ExUnregisterServiceAuthPackage`, a new export of `ExW2kSvc.dll`, the exact
    inverse of the registration -- every other package kept in its order, the value deleted
    when `ExW2kSvc` was all of it (the state the registration started from). Also fixed: the
    registration read one character past the stored data when a list carried no terminator.
  * The installer no longer writes `SFCDisable` / `SFCScan`; the uninstall gives `SFCDisable`
    back Windows' default `0` when it holds the `0xFFFFFF9D` earlier versions wrote (any other
    value is the administrator's and stays).
  * `HKLM\SOFTWARE\ExWrapper` is deleted with everything below it (`RegDeleteKeyTree`).

**Tests.** `test/host/exsvcauth_hosttest.py` (48/0): the two list editors over a stand-in for the
one registry value -- appended after the existing packages, register-then-unregister gives back
the original bytes for real Windows 2000 lists, every `ExW2kSvc` entry in any letter case taken
out and nothing else, the value deleted when it was all of it, lists ending in zero, one or three
NULs, a key that cannot be opened, a write or delete that fails, a list too large to parse (all
reported, the list unchanged), only that key and value opened, every key closed.
`harness/run-uninstall-check.sh` now also reads the image after the graceful power-down
(`harness/uninstall_offline_check.py`): the LSA list, pending restart operations, the service,
the install record and Add/Remove Programs entry, `SFCDisable`, `AppInit_DLLs`, both roots, every
module, any `*.exnew` / `*.exwold*` / `*.new` / `*.cachenew` left in system32 or dllcache,
`%ProgramFiles%\ExWrapper` (its localized name read from the hive), both catalogs, and the
originals byte for byte in system32 and dllcache, and Windows' own Windows Installer files
against the clean master image. On the image of the failed check it reports exactly the
findings above (and the four protected Windows Installer files not restored either;
`msisip.dll`, which WFP does not protect, was).

**Validated on Windows 2000 (2026-12-08).** Upgrade acceptance run #20 with this installer --
the modules, the 18 system DLLs and the Windows Installer files all replaced through the new
staged replacement -- gives the results of run #19 (`GAES3-SYSAUG-COUNT 18` with no DIFFERS,
AESPROV 20/20, FILECOPY 15/15, CRYPT32 26/26, OLEI8 6384/6384, 9 of 10 applications). The
uninstall check on the machine it left, with the uninstaller Add/Remove Programs runs: all 23
files put back ("... Done" each), Windows restarted and logged on, phase B found the 18
originals byte-identical in system32 and dllcache and nothing of ExWrapper left; offline: the
Windows Installer files identical to the clean master's, lsass's list back to `msv1_0` alone, no
pending restart operation, no service, no install record or Add/Remove Programs entry,
`SFCDisable` back to 0, neither root, no module, no leftover file -- "RESULT: the machine is as
Windows had it".

## Rollup 1 rebase — the augmented system DLLs are built on Update Rollup 1 (KB891861)

**Decision (permanent).** ExWrapper targets **Windows 2000 SP4 + Update Rollup 1 (KB891861)**,
and the forwarder-augmented system DLLs it installs are built on the **Rollup 1** binaries, not
bare SP4. Rationale: Rollup 1 updates ~190 system files, several of them the very DLLs ExWrapper
augments. If the augmented set were based on bare SP4, installing it onto a Rollup 1 system would
**overwrite and regress** exactly those DLLs (losing Rollup 1's fixes) and leave the system in a
half-Rollup-1 state. Building the augmented set on Rollup 1 makes the install **preserve** Rollup 1.

**Which DLLs are rebased, and to what.** Of the 17 augmented system DLLs, the 10 that Rollup 1
updates are rebased onto the Rollup 1 binary; the 7 Rollup 1 does not ship stay at their SP4 base.

| sysrepl DLL | base | with Rollup 1 | note |
|---|---|---|---|
| `ntdll.dll` | 5.0.2195.6685 | **5.0.2195.7006** | + `RtlRandomEx`, keyed-event, `RtlCaptureContext` forwarders |
| `kernel32.dll` | 5.0.2195.6688 | **5.0.2195.7006** | Rollup 1 adds `HeapSetInformation`/`HeapQueryInformation` **natively** → no forwarder emitted for those two |
| `advapi32.dll` | 5.0.2195.6710 | **5.0.2195.7038** | union: LsaLookupNames redirect + Safer/token + Cred* forwarders |
| `rpcrt4.dll` | 5.0.2195.6701 | **5.0.2195.7020** | SPP forwarders + `RpcServerRegisterIfEx`/`RpcBindingSetAuthInfoExW` hooks |
| `shell32.dll` | 5.0.3700.6705 | **5.0.3900.7032** | Mypal forwarders |
| `dnsapi.dll` | 5.0.2195.6680 | **5.0.2195.7003** | `DnsFree` forwarder |
| `msv1_0.dll` | 5.0.2195.6680 | **5.0.2195.6926** | passwordless LocalService/NetworkService logon redirect |
| `user32.dll` | (SP4) | **Rollup 1** | `IsWinEventHookInstalled` forwarder |
| `ole32.dll` | (SP4) | **5.0.2195.7034** | `CoRegisterInitializeSpy`/`CoRevokeInitializeSpy`/`CoGetProcessIdentifier` → ExOle (Office 2010 applications) |
| `shlwapi.dll` | (SP4) | **5.0.3900.7032** | 27 XP shlwapi forwarders → ExShlwap (`SHCreateStreamOnFileEx`, `StrCmpLogicalW`, …) |
| `ws2_32` `psapi` `iphlpapi` `dbghelp` `wtsapi32` `oleaut32` `msvcrt` | — | *not in Rollup 1* | SP4 base kept, augmented as before |

The Rollup 1-augmented set is kept in-tree at **`build/sysrepl_rollup1/`** (so it survives a `/tmp`
wipe), and `build/assemble_package.sh` lays it into `dist/.../sysrepl/`. The embedded WFP-trust
catalog (`build/catsign/exwrap.cat`, compiled into the installer by `gen_trust_header.py`) carries
the **Authenticode hashes of these Rollup 1 DLLs** — verified: all 17 members present — so WFP
accepts the swap by catalog, not merely by the belt-and-suspenders watcher stop.

**Regenerating from newer Rollup 1 DLLs.** Re-run `build/augment_system_dlls.sh` with the Rollup 1
binaries as `IN_*` (the Office/service campaign: `rpcrt4`, `dnsapi`, `msv1_0`, `msvcrt`, and the
`advapi32` union via `tools/augment_advapi32_union.py`); the Mypal superset campaign supplies
`kernel32`/`user32`/`ntdll`/`shell32`. Each forwarder is emitted **only for an API the Rollup 1
binary still lacks** — e.g. a Rollup-1-native `kernel32!HeapSetInformation` is left as the native
export, not forwarded. Then run `tools/augment_sysrepl_office.py build/sysrepl_rollup1
<ole32.dll> <shlwapi.dll>` (the Rollup 1 system's own two files): it adds the forwarders
Office 2010's *applications* import by name — kernel32 (`IsProcessInJob`,
`GetThreadIOPendingFlag`, `GetVolumePathNamesForVolumeNameW`, `GetDllDirectoryW`, the
activation-context family …), advapi32 (the Credential Manager cluster), ole32, shlwapi,
ws2_32 (`WSANSPIoctl`, `GetAddrInfoW` …), rpcrt4 (`RpcError*`), shell32
(`SHGetFolderPathAndSubDirW`) — brings `ole32.dll` and `shlwapi.dll` into the set, and
refuses a kernel32 that exports `FindActCtxSectionStringW/A` (see "Side-by-Side in the
Windows 2000 image loader": it would break every Visual C++ 2005/2008 runtime installed in
system32). It is idempotent. Refresh `build/sysrepl_rollup1/`, rebuild the catalog with
`make_catalog.py`, then `build-setup.sh` + `assemble_package.sh`.

**Installer enforcement.** `ExWrapperSetup.exe` refuses to install without Rollup 1
(`Rollup1IsInstalled()` in `modules/exsetupgui/exwrapsetup.c`): it accepts either a running
`ntdll.dll` revision `>= 7006` **or** the `KB891861` hotfix registry key — both numeric /
key-presence, hence locale-independent — and otherwise aborts before touching anything, with the
localized `EX_STR_NEED_ROLLUP1` message (silent-mode exit code `6`, no reboot). `/uninstall` is
exempt. The ntdll-revision test also stays true once ExWrapper's own Rollup-1-based augmented
`ntdll` is in place, so re-installing over an already-shimmed system is correctly allowed.

> Note: the `I_RpcBindingInqLocalClientPID` LRPC client-pid offset differs between the two bases —
> **+0x8C on SP4, +0x94 on SP4 Update Rollup 1** (Rollup 1 grows the LRPC call-object header by 8
> bytes); `ExRpcrt4` tries both known offsets and then the signature-anchored fallback, so it is
> correct on either base.
