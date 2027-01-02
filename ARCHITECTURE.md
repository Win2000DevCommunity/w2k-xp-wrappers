# ExWrapper — a Windows 2000 compatibility shim suite

ExWrapper brings Windows XP / Server 2003 era Win32 functions to **Windows 2000**
by implementing them with primitives that genuinely exist on Windows 2000 — NT
native calls (`ntdll`), the Win32 functions W2K already ships, and the registry.
**Nothing is stubbed.** Every exported function is a real, working reimplementation,
verified to behave identically to the native XP function.

The suite works on **every localized edition** of Windows 2000 (English, Japanese,
Russian, German, …): it never hardcodes a localized string or path, and every
ANSI⇄Unicode conversion goes through the system's active code page (`CP_ACP`).

It is also built for the **i586 (original Pentium) instruction set**, so it runs on
any CPU Windows 2000 itself supports — not just later Pentium Pro / II / III machines.

## Prerequisite — Windows 2000 SP4 **Update Rollup 1 (KB891861)**

ExWrapper requires **Windows 2000 SP4 with Update Rollup 1 (KB891861)** and refuses to
install without it. This is permanent and by design: the forwarder-augmented system
DLLs the suite installs are built **on top of Rollup 1**, not bare SP4. Each DLL that
Rollup 1 updates ships as the **Rollup 1 binary plus the XP-era forwarders** —
`ntdll` / `kernel32` `5.0.2195.7006`, `advapi32` `7038`, `rpcrt4` `7020`,
`shell32` `5.0.3900.7032`, `dnsapi` `7003`, `msv1_0` `6926` — so installing them onto a
system that already has Rollup 1 **preserves** Rollup 1 instead of regressing it, while
adding only the exports Rollup 1 still lacks. (Where Rollup 1 added an API natively —
e.g. `kernel32!HeapSetInformation` / `HeapQueryInformation` — ExWrapper emits no
forwarder and the native export is used.) The DLLs Rollup 1 does not ship stay at their
SP4 base, augmented as before (`ws2_32`, `psapi`, `iphlpapi`, `dbghelp`, `wtsapi32`,
`oleaut32`, `msvcrt`).

`ExWrapperSetup.exe` enforces this: before touching anything it checks the running
`ntdll.dll` revision (`>= 7006`) or the `KB891861` hotfix registry key — both numeric /
key-presence tests, so the gate works on every localized edition — and aborts with a
clear message (silent-mode exit code `6`) if Rollup 1 is absent. Install Rollup 1 first,
then run Setup. See `DEFERRED_LOWLEVEL.md` → "Rollup 1 rebase" for how the augmented set
is regenerated from newer Rollup 1 DLLs.

## Prerequisite — **Internet Explorer 6 SP1**

ExWrapper also requires **Internet Explorer 6 Service Pack 1** (6.0.2800.1106), the last
Internet Explorer made for Windows 2000, and refuses to install without it. Two of the system
DLLs it augments belong to Internet Explorer -- `shlwapi.dll` and `urlmon.dll` -- and Internet
Explorer's setup replaces them; requiring 6 SP1 means its setup has run *before* ExWrapper
augments them (afterwards it would replace the augmented files and take Windows XP's functions
away from Office until Setup is run again), and Office 2010 needs it anyway (InfoPath does not
start with an older one). With 6 SP1 in place, twelve of the shlwapi functions ExWrapper would
otherwise add (`StrCmpLogicalW`, `StrToInt64ExW`, `SHCreateStreamOnFileEx`, ...) and urlmon's
`CreateURLMonikerEx` are Internet Explorer's own, and the augmenter leaves them so.

`ExWrapperSetup.exe` checks that system32's `shlwapi.dll` and `urlmon.dll` are both 6.0.2800.1106
or later (numeric, found through the system directory: the same on every language edition;
the augmented copies of an installed ExWrapper keep Internet Explorer's version, so re-running
Setup passes) and otherwise shows a localized message and stops before touching anything
(silent-mode exit code `7`). Install Internet Explorer 6 SP1, restart, then run Setup. Should an
Internet Explorer update replace `shlwapi.dll` or `urlmon.dll` later, ExWrapper
augments the newer files by itself after the next start and keeps them as the originals; the uninstaller never puts a
backup over a file Windows put in `system32` since (an update, or a change of the computer type
in Device Manager).

**ExWrapper is installed once.** After switching a machine from "ACPI Uniprocessor PC" to "ACPI
Multiprocessor PC" in Device Manager (a second processor, say) Windows puts its multiprocessor
`ntdll.dll`, `kernel32.dll` and `winsrv.dll` in place of the augmented ones; ExWrapper augments
them at once, while the wizard is still open, and the restart the wizard asks for is all there is
to do. When an update of Windows replaces an augmented file, ExWrapper's service finds out at the next start,
augments the new file and says that a restart is due (`DEFERRED_LOWLEVEL.md` B18).

## Modular architecture

One shared core plus one module per Windows system DLL we extend. An application
loads only the modules whose functions it actually calls, which keeps working-set
and DLL-initialisation cost low.

```
  ExCore.dll     shared runtime  (base 0x5C000000)
     │             • ntdll routine resolver        (ExCoreGetNtRoutine: reads ntdll's
     │               export directory, never the loader -- Windows 2000's GetProcAddress
     │               takes the loader lock, which XP's ntdll routines never do)
     │             • CP_ACP ANSI⇄Unicode conversion (ExCoreAnsiToWide / …WideToAnsi)
     │             • NTSTATUS → Win32 error mapping (ExCoreSetLastErrorFromNtStatus)
     │
     ├── ExKernel.dll   kernel32 additions   (base 0x5C040000)  imports ExNtdll's Vista Rtl*
     │                  routines as Vista's kernel32 imports ntdll's (SRW locks, condition
     │                  variables, one-time initialization)
     ├── ExAdvapi.dll   advapi32 additions   (base 0x5C080000)
     ├── ExNtdll.dll    ntdll additions      (base 0x5C0C0000)  built first: ExKernel links to it
     ├── ExGdi.dll      gdi32 additions      (base 0x5C140000)
     ├── ExShell.dll    shell32 additions    (base 0x5C180000)
     ├── ExShlwap.dll   shlwapi additions    (base 0x5C1C0000)
     ├── ExSetup.dll    setupapi additions   (base 0x5C200000)
     ├── ExMsvcrt.dll   msvcrt additions     (base 0x5C240000)
     ├── ExComctl.dll   comctl32 additions   (base 0x5C280000)
     ├── ExWsock.dll    ws2_32 additions     (base 0x5C2C0000)
     ├── ExUser.dll     user32 additions     (base 0x5C300000)
     ├── ExOle.dll      ole32 additions      (base 0x5C340000)
     ├── ExOleaut.dll   oleaut32 additions   (base 0x5C540000)
     ├── ExCrypt.dll    crypt32 additions    (base 0x5C5C0000)
     ├── ExUrlmon.dll   urlmon additions     (base 0x5C600000)
     ├── ExNls.dll      kernel32's locales   (base 0x5C100000)  XP's invariant locale, Vista's locale
     │                  names, named-locale functions and preferred UI languages; imports
     │                  kernel32 only (csrss.exe loads it: user32/gdi32 import them)
     ├── ExDbghelp.dll  XP's minidump writer (base 0x5C640000)  dbghelp's MiniDumpWriteDump and
     │                  MiniDumpReadDumpStream (Windows XP's error reporting, Office's DW20)
     ├── ExSpool.dll    winspool additions   (base 0x5C680000)  XP's IsValidDevmodeW/A (Office checks
     │                  a document's printer DEVMODE with it)
     ├── ExAds.dll      activeds additions   (base 0x5C700000)  XP's BinarySDToSecurityDescriptor /
     │                  SecurityDescriptorToBinarySD (#29/#30; InfoPath reads directory objects' SDs)
     ├── ExHid.dll      hid additions        (base 0x5C740000)  XP's HidD_GetInputReport /
     │                  HidD_SetOutputReport / HidD_GetMsGenreDescriptor (SDL's HID support in Steam)
     ├── ExVersion.dll  kernel32's version functions (base 0x5C6C0000)  answered by the module that
     │                  asks: Windows XP SP3 for Office 2010's modules in any program; imports
     │                  kernel32 only (winlogon and lsass load it: advapi32 imports them)
     ├── ExW2kSvc.dll   LSA auth package     (base 0x5C380000)
     ├── uxtheme.dll    XP's uxtheme, classic style (base 0x5C3C0000) ← ExUxTheme
     ├── ExMsi.dll      msi additions        (base 0x5C400000)  Windows Installer follows the
     │                  program: a package is told the Windows that its program sees
     ├── ExRpcrt4.dll   rpcrt4 additions     (base 0x5C440000)
     ├── ExDnsapi.dll   dnsapi additions     (base 0x5C480000)
     ├── Bcrypt.dll     CNG hashing          (base 0x5C4C0000)   ← ExBcrypt
     ├── ncobjapi.dll   XP's WMI events of programs without COM (base 0x5C8C0000) ← ExNcobjapi
     ├── wbem\ExWbem.dll    WMI's locator with XP's connection flags (base 0x5C780000)
     │                  (CLSID_WbemLocator's server, around Windows 2000's own wbemprox.dll),
     │                  XP's proxy of a WMI namespace, WMI's objects as XML text;
     │                  a COM server registered by the installer
     └── wbem\wmicookr.dll  XP's formatted performance classes (base 0x5C880000) ← ExWmicookr
                        (a COM server: the WMI service and programs' refreshers load it)

  plus standalone executables / residents (not host-DLL shims):
     ExSvcHost.exe   LocalSystem bridge service (runs programs as S-1-5-19/20)
     ExSvcAcctd.exe  service-account preparer + ObjectName watcher
     ExSpoof.exe     per-process OS-version spoofer (PEB; XP SP3 by default, with /newer the
                     Windows the program needs)
     ExCompat.dll    registry-driven, per-application OS-version shim (resident)
     ExCompatCfg.exe command-line tool to manage ExCompat's saved entries
     ExSpoofGui.exe  friendly classic-Windows front-end over ExSpoof/ExCompatCfg, and "Run as
                     newer NT" in the menu of programs and packages
     ExWerFault.exe  the AeDebug crash handler: Vista's application recovery and restart
     wbem\ExWmiPrv.exe  WMI's provider host: Windows XP's WMI providers run in it
```

**Where the modules load.** Every module has its own 256 KB slot in one block
of the address space, 0x5C000000 to 0x5D000000 (16 MB, room for 64 modules).
The block was chosen to stay clear of the addresses programs ask for: EXEs at
0x00400000, DLL compilers' default 0x10000000, the big application DLLs that
sit between 0x10000000 and 0x30000000 (Chromium's chrome.dll asks for
0x1A000000 and is 221 MB long; Steam's libcef and Office's own DLLs sit near
0x10000000), and Windows 2000's system DLLs from 0x60000000 upwards. A DLL
that finds its preferred address taken is relocated, and every page the
loader fixes up becomes private memory of that process: with the modules at
their old bases (0x10000000 to 0x30000000) each Supermium process carried
about 220 MB of private copies of chrome.dll, and a machine with 1 GB ran out
of memory within a minute. `tools/check_module_slots.py` checks the layout on
every build and when the package is assembled (no module outside the block,
off its slot boundary, larger than its slot or overlapping another). The same
holds for the system DLLs the installer augments: the new export section makes
each one longer, and one whose image would reach another system DLL's range
(on Windows 2000 SP4 + Rollup 1, gdi32 reached ntdll) is moved by the
installer to the nearest free place in the system DLLs' area, after reading
every system DLL's range on the machine itself (`exwrapsetup.c` Section 10d,
step 1b; `exaugment.c`). `test/imagebasetest.c` (IMGBASE.EXE) checks on the
target that every module a program loads sits at the address it is linked for.

**ExCore, ExNtdll and ExKernel stay loaded for the life of the process.** The
augmented ntdll and kernel32 forward names to them, and a forwarder is
resolved once, when a program is bound: the address it gets must stay valid
until the process ends. Windows 2000's loader does not count the static
imports of a DLL that another DLL's DllMain loads while the process starts
(ExCompat, loaded through AppInit_DLLs, loads ExKernel, which imports
ExNtdll): ExNtdll was left with a load count of 0, and the first
LoadLibrary / FreeLibrary pair on any module that imports it unmapped it under
a running ExKernel (mobsync.exe crashed at logoff in ExNtdll's loader-shutdown
note). Each of the three modules therefore pins itself in its DllMain, as
Windows XP's LdrAddRefDll(LDR_ADDREF_DLL_PIN) pins a module: its loader entry's
load count is set to 0xFFFF, the value Windows 2000's and XP's loaders never
decrement (`ExCorePinModuleForProcessLifetime`, core/excore.c;
`test/pintest.c`, PINTEST.EXE, checks the counts and a LoadLibrary /
FreeLibrary pair on the target).

### Modules implemented so far (all validated W2K-shim == XP-native)

| Module | Host DLL | Functions | Highlights |
|---|---|---|---|
| ExKernel | kernel32, psapi | 128 | **GetSystemTimes, GetProcessHandleCount, CheckRemoteDebuggerPresent** (Windows XP SP3's own code, ported; exported by the augmented kernel32 for every program: process monitors, crash reporters, debugger checks), **Set/GetDllDirectoryW/A** (process DLL-directory string, exact XP get/set contract), process/module info, **GetModuleHandleEx** (`exkernel_modulehandle.c`: Windows XP's; finding a module and taking the reference are one step; B64), GetSystemRegistryQuota, **AddVectoredExceptionHandler** (→ExNtdll), **Side-by-Side activation contexts (12): CreateActCtxW/A, Activate/Deactivate/GetCurrentActCtx, AddRef/Release/ZombifyActCtx, QueryActCtxW, FindActCtxSectionStringW/A, FindActCtxSectionGuid** (manifest parser in exsxs.c; every lifetime/activation/query/find operation delegates to the ntdll Rtl*ActivationContext engine in ExNtdll, the XP architecture; QueryActCtxW maps its flags to ntdll's as XP's does, and the loader's DLL manifest prober -- XP's BasepProbeForDllManifest -- is given to ExNtdll for the module forms, DEFERRED_LOWLEVEL.md B44), **AttachConsole** (Windows XP's: the calling thread names the process whose console it joins to ExConsrv in csrss, then Windows 2000's own AllocConsole is attached there and sets the process up as XP's AttachConsole does -- `exkernel_console.c`; ATTACH_PARENT_PROCESS, XP's errors; `test/attachconsoletest.c`, the same 16 answers as XP SP3; beyond XP, a standard handle XP's answer names that the attached process does not have -- cmd.exe's handle 7 after `> file 2>&1` -- gets the console's own CONIN$ / CONOUT$ in that slot: DEFERRED_LOWLEVEL.md B14, B37), **ConvertFiberToThread / ConvertThreadToFiber / DeleteFiber** (Windows XP's fiber conversion, `exkernel_fiber.c`: the augmented kernel32 forwards ConvertFiberToThread here and repoints the other two -- originals at ordinals 1139/1140 -- so the TEB byte HasFiberData is kept as XP keeps it; AnyDesk imports ConvertFiberToThread; `test/fibertest.c`, the same 11 answers as XP SP3), **Windows XP's kernel32 functions ExKernel had implemented without kernel32 exporting them, each brought to Windows XP SP3's own code and published** (DEFERRED_LOWLEVEL.md E; `test/xpkernel32test.c`, the same 161 answers as XP SP3): **CheckNameLegalDOS8Dot3W / A** (XP's code over ntdll's RtlIsNameLegalDOS8Dot3, the file systems' rule in the machine's OEM code page), **DebugBreakProcess** (XP's: ntdll's DbgUiIssueRemoteBreakin starts the break-in thread, ntdll's DbgUiRemoteBreakin -- code inside the augmented ntdll -- in the target, which breaks in only when a debugger will see it, swallows a breakpoint no debugger takes and frees its own stack: a process no debugger watches runs on), **GetCPFileNameFromRegistry** (XP's code over the machine's Nls\\Codepage key, with Windows Vista's bounded copy), **GetSystemRegistryQuota**, **Get/SetFirmwareEnvironmentVariableW / A** (XP's code over ntdll's Nt{Query,Set}SystemEnvironmentValueEx, which give Windows XP's x86 kernel's answer: ERROR_INVALID_FUNCTION once the arguments pass), **the NUMA functions: GetNumaHighestNodeNumber, GetNumaProcessorNode, GetNumaNodeProcessorMask, GetNumaAvailableMemoryNode, GetNumaProcessorMap, GetNumaAvailableMemory, NumaVirtualQueryNode** (XP's code over ntdll's NtQuerySystemInformation classes 55 / 60, which ExNtos.sys answers as XP's kernel does: one node holding every processor and all free memory; NumaVirtualQueryNode over the working set), **the geographical locations: GetGeoInfoW, GetUserGeoID, SetUserGeoID, EnumSystemGeoID** (XP's code over Windows XP SP3's geo.nls table, its 260 nations in its order, `exkernel_geo_data.c` from `tools/gen_exkernel_geo.py`; GEO_FRIENDLYNAME / GEO_OFFICIALNAME, kernel32's own translated resources on XP, not yet), and -- forwarded as XP's kernel32 forwards them -- **EncodeSystemPointer / DecodeSystemPointer, RestoreLastError** (to ntdll) and **the LZ family (14)** (to the machine's lz32.dll); EncodePointer / DecodePointer (on to ntdll's, one cookie), SList, time zones, **GetLogicalProcessorInformation** (the faithful XP wrapper over NtQuerySystemInformation class 0x49 in the ExNtdll foundation; synthesizes the single-package core/package/NUMA map from the live active-processor set), **SetThreadUILanguage** (XP SP3's console-language choice; MSO.DLL calls it through its optional-entry table without a NULL test), **CreateMemoryResourceNotification / QueryMemoryResourceNotification** (open and read Windows XP's `\KernelObjects\LowMemoryCondition` / `HighMemoryCondition`, which ExNtos.sys keeps as XP's memory manager does -- DEFERRED_LOWLEVEL.md A20), **IsProcessInJob**, **GetVolumePathNamesForVolumeNameW**, **CopyFileExW / CopyFileExA with Windows XP's copy flags** (the augmented kernel32 forwards both here; `COPY_FILE_ALLOW_DECRYPTED_DESTINATION` -- which the Windows 2000 engine refuses, its bit being a private PrivCopyFileExW flag there -- is honoured, every other bit XP refuses is refused, and the genuine routines, kept at kernel32 ordinals 1100/1101, do the copy; Office 2010's document cache CSI.DLL needs it -- `exkernel_filecopy.c`), the **Side-by-Side loader integration** (`exsxs_loader.c`: the WinSxS store, the process default and the **system default** activation contexts, CreateProcess/LoadLibrary redirection -- see DEFERRED_LOWLEVEL.md B2 --, and **Windows XP's rule that a process's activation contexts come before the Known DLLs**: inside CreateProcess the Known DLLs the new process's contexts redirect out of the system directory -- Common Controls 6.0's comctl32.dll -- are named to ExNtos.sys with the new process's handle, so its loader takes the assembly's file, DEFERRED_LOWLEVEL.md A30, `test/knowndlltest.c`; **Internet Explorer 6's shell modules keep the common controls of the Windows 2000 shell they live in**: CreateActCtx from the manifest of browseui.dll or shdocvw.dll in the system directory gives Windows 2000's answer (no context), so they use Windows 2000's comctl32 with Windows 2000's shell32, as on Windows 2000, `exsxs_shellmodules.c`, DEFERRED_LOWLEVEL.md B43; the window classes of a program's assemblies are Windows XP's versioned classes, in ExUser), and **Windows XP's process-shutdown semantics** (`exkernel_shutdown.c`: kernel32's call to ntdll!LdrShutdownProcess reported to ExNtdll, so `RtlDllShutdownInProgress` turns TRUE before the first DLL_PROCESS_DETACH as on XP; Windows 2000's MLang keeps XP's object lifetime -- its private heap is left to a terminating process -- which ends OneNote's crash report on closing) , **GetGeoInfoA** (XP SP3's: GetGeoInfoW then the ANSI code page; ICU's icuuc.dll -- Steam, Chromium Embedded), **GetSystemDEPPolicy / GetProcessDEPPolicy / SetProcessDEPPolicy** (Windows XP SP3's code with Windows 2000's answers -- the AlwaysOff policy from the shared user data, execution allowed and permanent for every process, XP's flag checks and then ERROR_ACCESS_DENIED for a change, the answer Chromium's sandbox accepts from a fixed policy; `exkernel_dep.c`), **GetPerformanceInfo** (psapi's: Windows XP's code over the same four system information classes, counting processes, threads and handles with XP's walk of the process list; the augmented psapi.dll forwards it; Chromium Embedded's memory statistics; `exkernel_psapi.c`), **GetProcessImageFileNameW / GetProcessImageFileNameA** (psapi's: Windows XP's code over NtQueryInformationProcess class 27, which ExNtos.sys answers -- the `\Device\HarddiskVolume1\...` name, XP's buffer and error rules, the ANSI form converted and counted as XP's psapi does; Mypal's xul.dll imports the W form; `exkernel_psapi.c`, `test/procimagetest.c`), **SetInformationJobObject / QueryInformationJobObject with Windows XP's JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE** (the augmented kernel32 forwards both here; Windows 2000's kernel refuses the flag, and Chromium's sandbox -- Steam's web helper -- sets it on every sandboxed process's job, so no page renderer could start: the genuine routines, kept at kernel32 ordinals 1137/1138, keep every other limit, the flag is set, reported and cleared as XP's kernel does it, with XP's refusals, and the ExSvcHost service ends every process of the job, exit code 0, when its last handle is closed; `exkernel_jobclose.c`, `test/jobclosetest.c`); **Windows Vista's application recovery and restart registration** (nine kernel32 names, Vista SP2's code: the block behind PEB offset 0x230 that Windows 2000's kernel leaves free, read from a crashed program by ExWerFault.exe -- the AeDebug crash handler, which runs the program's callback in it, hands the crash on to the previous debugger or Windows 2000's own "Application Error" message and restarts the program; `exkernel_apprecovery.c`, `include/exwer.h`, `modules/exwerfault/`), and **ExWrapper's part of a Windows DLL that few programs load** (`exkernel_moduleparts.c`: with msi.dll comes ExMsi's part, DEFERRED_LOWLEVEL.md B53), **Windows XP's cache of programs that need no compatibility layer** (`exkernel_appcompatcache.c`: BaseCheckAppcompatCache and the seven functions around it, with Windows XP's shared memory and registry value), **SetFileShortNameW/A** (`exkernel_shortname.c`: another 8.3 name for a file; the work is done in ExNtos.sys) and, from Windows Server 2003 and Windows Vista, **SetEnvironmentStringsW/A and NeedCurrentDirectoryForExePathW/A** (`exkernel_environment.c`); `test/xpbasefunctionstest.c`, `test/shortnametest.c`; DEFERRED_LOWLEVEL.md B65, B66 |
| ExNtdll  | ntdll    | 181 | **bsearch and RtlGetNtVersionNumbers, exported by the augmented ntdll for every program** (Git for Windows 2.10, the last release for Windows XP: its MinGW-w64 programs import bsearch from ntdll, its MSYS2 runtime msys-2.0.dll RtlGetNtVersionNumbers): bsearch is Windows XP's -- the C runtime's algorithm, which probes and returns among equal keys differently from a textbook binary search; RtlGetNtVersionNumbers gives the running system's version as XP's gives its own build's, whatever version a program was given in its PEB, **The loader lock for system components (2): LdrLockLoaderLock / LdrUnlockLoaderLock** (Windows 2000's own loader lock, PEB->LoaderLock, with XP's argument checks, cookie and TRY_ONLY answers; Windows XP's faultrep.dll holds it), **Windows XP's lock-free SList under its seven ntdll names** (RtlInitializeSListHead, RtlInterlockedPush/Pop/FlushSList, RtlFirstEntrySList, RtlQueryDepthSList, the fastcall RtlInterlockedPushListSList; kernel32's names reach the same code), **Windows XP's filtered debug output** (DbgPrintEx, vDbgPrintEx, vDbgPrintExWithPrefix, Dbg/Nt/ZwQueryDebugFilterState, Dbg/Nt/ZwSetDebugFilterState; the filter kept by ExNtos.sys; `exntdll_dbgprint.c`), **RTL in-memory IStream (16): RtlInitMemoryStream + Read/Seek/Stat/AddRef/Release/QueryInterface/CopyTo (and the read-only E_NOTIMPL methods), a faithful read-only memory stream**, **Keyed events (NtCreateKeyedEvent/NtOpenKeyedEvent/NtReleaseKeyedEvent/NtWaitForKeyedEvent, + Zw aliases): faithful user-mode rendezvous on W2K primitives**, **NtSuspendProcess / NtResumeProcess (+Zw aliases), forwarded by the augmented ntdll** (Windows XP's services: PROCESS_SUSPEND_RESUME checked on the handle, STATUS_PROCESS_IS_TERMINATING for an ending process, every thread suspended or resumed and its own result ignored; Chrome 49's crash handler suspends a crashed process with them; `exntdll_suspendprocess.c`, `test/suspendprocesstest.c`), **RTL AVL generic tables (10, incl. directory-style enumeration)**, **Vectored Exception Handling** (dispatcher hook), RtlCaptureContext/StackBackTrace, `_vsnwprintf` (the C runtime's string-stream contract, as XP's ntdll: exact fill, truncation, WEOF), **IPv4/IPv6 address⇄text: Windows XP's sixteen RtlIpv4/6StringToAddress and RtlIpv4/6AddressToString routines** (Windows XP SP3's code, held to XP's ntdll byte for byte in the CPU emulator; `exntdll_iptext.c`; the augmented ntdll forwards all sixteen by name), Rtl SList, UNICODE_STRING helpers, `_CIcos/_CIsin/_CIsqrt/_CIlog`, X65599 hash, RtlComputeCrc32, **small Rtl helpers (8): RtlMapSecurityErrorToNtStatus (SEC_E_→NTSTATUS table), RtlGetLastNtStatus & RtlGetFrame/RtlPushFrame/RtlPopFrame (TEB fields at +0x0BF4/+0x0FB0), RtlAddressInSectionTable (PE RVA→file offset via RtlImageRvaToSection), RtlGetNativeSystemInformation (=NtQuerySystemInformation on 32-bit), RtlDllShutdownInProgress** (TRUE from kernel32's LdrShutdownProcess on, as on XP), **token-open Ex (4): NtOpenProcessTokenEx / NtOpenThreadTokenEx (+Zw aliases)** (Windows XP's services as a user-mode caller meets them: HandleAttributes may hold OBJ_KERNEL_HANDLE and nothing else -- OBJ_INHERIT included, anything else is STATUS_INVALID_PARAMETER, checked first -- then Windows 2000's own service opens the token; forwarded by the augmented ntdll for Chromium's sandbox in Steam's web helper; `exntdll_tokenex.c`), **RTL growable buffers (2): RtlpEnsureBufferSize + RtlMultiAppendUnicodeStringBuffer** (the static-to-heap RTL_BUFFER grow primitive and the multi-source UNICODE_STRING concatenator built on it), **RtlComputePrivatizedDllName_U** (SxS ".local" DLL-redirection path builder: reads PEB ImagePathName, emits `<dir>\<base>[.DLL]` and `<image>.Local\<base>[.DLL]`), **ExNtdll's own NtQuerySystemInformation (+ZwQuerySystemInformation)** (SystemLogicalProcessorInformation 0x49 for kernel32's GetLogicalProcessorInformation; every other class passed to the machine's ntdll, whose export answers the NUMA classes 55 / 60 through ExNtos.sys), **Windows XP's remote break-in: DbgUiIssueRemoteBreakin** (XP's code over Windows 2000's RtlCreateUserThread; kernel32's DebugBreakProcess calls it) **and the thread it starts, DbgUiRemoteBreakin** (code inside the augmented ntdll, a routine: it runs in another process, which may have no ExWrapper module), **RtlGetLastWin32Error, RtlSetLastWin32Error, RtlRestoreLastWin32Error** (kernel32's RestoreLastError forwards to the last), **Nt/ZwQuerySystemEnvironmentValueEx, Nt/ZwSetSystemEnvironmentValueEx** (Windows XP's x86 kernel's answer, STATUS_NOT_IMPLEMENTED: no EFI firmware variables on an x86 machine), **SxS activation-context Rtl* family (11): RtlCreateActivationContext, Rtl{AddRef,Release,Zombify,Activate,Deactivate}ActivationContext, RtlGetActiveActivationContext, RtlIsActivationContextActive, RtlQueryInformationActivationContext, RtlFindActivationContextSection{String,Guid}** (the ntdll activation-context engine XP owns and kernel32 wraps: object lifetime with the XP notification contract, a per-thread activation stack, and section lookups; exsxs.c's kernel32 Act* API delegates here), **every module's own activation context, as Windows XP's loader keeps it in the module's loader entry** (`exntdll_sxsmodule.c`: **LdrSetDllManifestProber**, through which ExKernel gives the loader XP's manifest prober -- a DLL's RT_MANIFEST resource 2 --, and the context active when LoadLibrary mapped a module without one; RtlQueryInformationActivationContext's IS_HMODULE / IS_ADDRESS forms read it, with XP's flags, errors and reference rule: Office 2010's isolation-aware mso.dll asks for its own that way; DEFERRED_LOWLEVEL.md B44); and, as code inside the augmented ntdll itself (a routine, `tools/sysdll_routines.py`, not a forwarder: ntdll is in every process, native ones included), **NtWaitForMultipleObjects / ZwWaitForMultipleObjects answering a satisfied wait for all objects as Windows XP's kernel does** (WAIT_OBJECT_0 / WAIT_ABANDONED_0 -- Windows 2000's kernel adds the index of the object signalled last once the waiter blocked; ntdll's own exports rerouted, names and ordinals kept; kernel32's WaitForMultipleObjects(Ex), user32's MsgWaitForMultipleObjects(Ex) and ole32's CoWaitForMultipleHandles reach it; `test/waitalltest.c`); Windows XP SP2's RtlEncodePointer / RtlDecodePointer / RtlEncodeSystemPointer / RtlDecodeSystemPointer exported by the augmented ntdll, the System forms over SharedUserData->Cookie (ExNtos.sys), taken when ExNtdll loads; **RtlUnhandledExceptionFilter / RtlUnhandledExceptionFilter2, exported by the augmented ntdll** (`exntdll_unhandled.c`: Windows XP's filter for its system components' own __except blocks; Windows XP's Text Services Framework, msctf.dll, imports it), **NtCompareTokens / ZwCompareTokens, exported by the augmented ntdll** (`exntdll_comparetokens.c`: Windows XP's kernel service's rules -- users, restricting SIDs, groups and privileges compared as XP's SepCompareSidAndAttributeArrays / SepComparePrivilegeAndAttributeArrays compare them, XP's statuses -- over Windows 2000's NtQueryInformationToken; advapi32's Safer token computation uses it; DEFERRED_LOWLEVEL.md B29), **NtTraceEvent / ZwTraceEvent** (`exntdll_trace.c`: one event from a program into a trace session's buffers, classic or a message of WPP software tracing, through ExNtos.sys; DEFERRED_LOWLEVEL.md A24, B5), **RtlNtPathNameToDosPathName and RtlpEnsureBufferSize** (`exntdll_ntpath.c`, `exntdll_strbuf.c`: the name programs write, made of the kernel's; Windows' installer of optional components, msoobci.dll; B60) and **LdrEnumerateLoadedModules** (`exntdll_loadedmodules.c`: a walk over a program's modules under the loader lock; B58), **LdrAddRefDll** (`exntdll_addrefdll.c`: one more user of a DLL, counted as Windows 2000's loader counts, or the DLL for good; B64), **NtUnloadKeyEx / ZwUnloadKeyEx** (`exntdll_unloadkey.c`: a registry hive goes when its last key is closed, and an event says so; the work is done in ExNtos.sys; B65), and Windows XP's **boot status file** (`exntdll_bootstatus.c`: RtlLockBootStatusData, RtlGetSetBootStatusData, RtlUnlockBootStatusData, RtlCreateBootStatusDataFile), **RtlIsThreadWithinLoaderCallout and RtlDllShutdownInProgress** (`exntdll_loadercallout.c`), **RtlNtStatusToDosErrorNoTeb** (`exntdll_statuserror.c`) (B66; `test/xpbasefunctionstest.c`) |
| ExNtos   | the kernel (`ExNtos.sys`, a boot-start driver) | -- | **ExWrapper's kernel-mode part: what Windows XP's kernel does for every program that no user-mode code can do in its place** -- **Windows XP's fast system calls** (`exntos_fastcall.c`: every processor's SYSENTER registers loaded with Windows XP's KiFastCallEntry built on Windows 2000's own KiSystemService -- the frame an `int 2Eh` leaves, Windows 2000's `iretd` exit --, XP's single-step case through a debug-trap filter, its virtual-8086 case, the registers reloaded after a sleep state by a #GP filter and the PowerState callback, and SharedUserData->SystemCall / SystemCallReturn pointed at the augmented ntdll's KiFastSystemCall / KiFastSystemCallRet, Windows XP's block byte for byte; set up when smss is created, kept until the restart; `test/fastcalltest.c`, every check as on XP SP3, on one processor and on two -- the machine switched to "ACPI Multiprocessor PC" in Device Manager, ExWrapper's setup run again); **the processor feature SSE2** (KUSER_SHARED_DATA.ProcessorFeatures[PF_XMMI64_INSTRUCTIONS_AVAILABLE], which Windows 2000's kernel never sets: set by Windows XP's KiInitializeKernel rule, CR4.OSFXSR and CPUID's FXSR and SSE2 on every active processor, before the first program starts; put back when the driver is stopped; `test/procfeaturetest.c`); **Windows XP's NtQuerySystemInformation answers that need the kernel**, through its device `\Device\ExNtos` and ntdll's rerouted NtQuerySystemInformation: **SystemProcessInformation as XP gives it** (class 5: given a buffer too small, XP reports the size the answer needs, Windows 2000 reports 0 -- Chrome 49's crash handler sizes its buffer from it and wrote no dump; and **every image name whole**, as the file system names the image file -- Windows 2000 keeps the first 15 characters, each cut to its low byte, so long names lose their end and names in Cyrillic, Greek, Chinese or Japanese come out unreadable in Task Manager and Toolhelp32's szExeFile; each name worked out once per process and kept, as XP keeps it), **SystemExtendedProcessInformation** (class 57: each thread's kernel stack and Win32 start address, each process's page directory) and **SystemExtendedHandleInformation** (class 64: every handle with full-width process ids and handle values -- the dump's handle list), **SystemNumaProcessorMap and SystemNumaAvailableMemory** (classes 55 and 60, as Windows XP's kernel answers them for the one node of the machine: its active processors and its free memory, XP's size and probe rules -- Windows XP's kernel32 NUMA functions read them; `exntos_numa.c`), and, through ntdll's rerouted NtQueryInformationProcess, **Windows XP's ProcessImageFileName** (class 27: a process's whole image file name, `\Device\HarddiskVolume1\...`, with XP's access, size and probe rules -- psapi's GetProcessImageFileNameW / A, which Mypal imports, are XP's over it), all built from Windows 2000's own process list, image sections and handle tables (`test/extprocinfotest.c`, `test/procnametest.c`, `test/procimagetest.c`, `test/exthandletest.c`); SharedUserData->Cookie set at load as Windows XP SP2's and Vista's kernels set it, kept when the driver stops (`exntos_cookie.c`); Windows XP's debug-print filter -- the 95 component masks and the WIN2000 mask from `Session Manager\Debug Print Filter`, NtQuery/SetDebugFilterState answered as XP's kernel answers them (`exntos_debugfilter.c`); **Windows XP's kernel exports for drivers built for Windows XP** (`exntos_exports.c`: the kernel's, the HAL's and ks.sys's export directories rebuilt in memory, each inside its module's own image as on every Windows -- a driver that reads these tables itself, as VirtualBox's Guest Additions do, believes no other (`exntos_exporttable.c`, DEFERRED_LOWLEVEL.md B55) --, with 106 names -- the 25 Windows XP's http.sys imports (push locks, in-stack queued spin locks, KeFlushQueuedDpcs, the kernel-mode WMI consumer through ExSvcHost's WMI bridge, the IPv4 / IPv6 text routines) and the 76 Kaspersky Anti-Virus 2019's XP drivers import (AVL tables, run-down protection, process and thread accessors, thread contexts, MDL protection, MmPrefetchPages, cancel-safe queues, registry callbacks notified from the registry services and the key type's parse and delete routines, KsGetObjectFromFileObject) -- each Windows XP SP3's code or behaviour; DEFERRED_LOWLEVEL.md A19, A21), **every name BlackWingCat's extended kernel adds to Windows 2000, each written from Windows XP SP3's own code** (only his list of names was used): the kernel's, and the driver libraries' -- published in ndis.sys, scsiport.sys and videoprt.sys as each is loaded, from `exntos_ndis.c` and `exntos_videoprt.c` over Windows 2000's own structures read from each library's code (`test/xpkexportstest2_driver.c`); Windows XP's HID devices that come and go, HidNotifyPresence (`exntos_hidclass.c`, over Windows 2000's hidclass.sys), and Windows XP's DualView, VideoPortCreateSecondaryDisplay (`exntos_dualview.c`, the second display of an adapter beside Windows 2000's videoprt.sys, and `exntos_displaychange.c`, what Windows XP's win32k.sys adds to a change of the desktop for such an adapter, through two imports of Windows 2000's win32k.sys bound in memory); DEFERRED_LOWLEVEL.md A31, **the boot drivers built for Windows XP the OS loader leaves out**, started once the boot volume is there (`exntos_bootdrivers.c`; A22), **Windows XP's contract for a WMI provider that registers a callback**, for the drivers built for Windows XP -- the WPP provider block's routine called with XP's six arguments through a stub Windows 2000 calls as a callback, every action on the block passed on with the stub, a deregistration returning once the driver's calls have returned (`exntos_wmiprovider.c`; A23), **Windows XP's event tracing for drivers and programs** -- WPP messages, the process in every event, a session's flush -- over Windows 2000's own sessions and buffers, found from IoWMIWriteEvent's code (`exntos_trace.c`; A24) -- and the rest of its kernel-mode WMI routines (`exntos_wmiquery.c`; A19) --, **Windows XP's rule for a Plug and Play driver built for Windows XP that is started before any device uses it** -- it stays loaded; IopLoadDriver's call of IopStartDriverDevices, found by its code, answers STATUS_SUCCESS instead of STATUS_PLUGPLAY_NO_DEVICE for such a driver, and NtUnloadDriver's service entry refuses to stop it as Windows XP's does (`exntos_driverload.c`; A25) --, **Windows XP's information classes for the kernel's own callers** -- NtQuerySystemInformation 55 / 57 / 60 / 64 and NtQueryInformationProcess 27 answered from the kernel's service table for drivers' Zw calls (`exntos_queryservices.c`; A27) --, **a vendor's own Windows 2000 settings for its driver built for Windows XP**, written from the load-image notification into the service's Parameters key before DriverEntry reads them -- Kaspersky's klif: SkipOsVersionChecks = 1, SysPatch = 0 (`exntos_drivercompat.c`; A26) -- and **Windows XP's memory condition events** (`exntos_memevents.c`, `\KernelObjects\LowMemoryCondition` / `HighMemoryCondition`; A20).; **Windows XP's rule that a process's activation contexts come before the Known DLLs** (`exntos_knowndlls.c`: NtOpenSection's service entry; a Known DLL the creator names for its new process -- ExKernel, inside CreateProcess -- is "not found" relative to \\KnownDlls for that process alone, so Common Controls 6.0's comctl32.dll comes from WinSxS; DEFERRED_LOWLEVEL.md A30); **the mice's own records for Windows XP's raw input** (`exntos_pointer.c`, `include/expointer.h`: when the first program registers the raw mouse, a filter device on top of every mouse's class driver copies what win32k reads there -- Windows 2000's win32k tells user mode only where the cursor goes, in whole pixels --; nothing is attached before; DEFERRED_LOWLEVEL.md "The mice's own records", `test/rawpointertest.c`); **Windows XP's quick search for IDE drives** (`exntos_idesearch.c`: Windows 2000's atapi.sys waits about five seconds per channel, at every start, for a second drive that is not there; Windows XP's remembers that nothing was there and waits one -- ExNtos gives Windows 2000's driver these rules in memory, through seven entries of its import address table, before it runs; a start is seconds faster on nearly every machine with IDE drives; DEFERRED_LOWLEVEL.md A32, `test/idesearchtest.c`); **Windows XP's device control codes for Windows 2000's own drivers** (`exntos_ctlcodes.c` and the files it names: a disk's size, geometry, partition and layout in the form that knows GUID partitions, empty tables, hot plug, a volume's length, every path a volume is reached under, the CD-ROM drive's configuration, speed, exclusive access and AACS codes, the ATA pass-through with 48-bit commands and DMA, the ports of USB hubs, a change notification of the IP driver withdrawn, memory encrypted by the security driver, the brightness of a notebook's panel (`\\.\LCD`, `exntos_brightness.c`) -- answered in memory, in front of disk.sys, partmgr.sys, ftdisk.sys, cdrom.sys, sfloppy.sys, mountmgr.sys, atapi.sys, usbhub.sys, tcpip.sys and ksecdd.sys, from what these drivers know -- and the kernel's six partition-table routines behind them, `exntos_partitionex.c`; DEFERRED_LOWLEVEL.md A33, `test/xpcontrolcodestest.c`); what Microsoft's driver frameworks need of Windows XP's kernel (`exntos_xpversion.c`, `exntos_seexports.c`, `exntos_usbtransfer.c`, `exntos_devicerestart.c`; DEFERRED_LOWLEVEL.md A35); USB devices that say themselves which driver they are for (`exntos_usbmsdescriptors.c`; A36) |
| ExComctl | comctl32 | 27 | **Forwarders to Windows 2000's own comctl32** -- DPA/DSA containers, Str_SetPtrW, window subclassing (SetWindowSubclass, GetWindowSubclass, RemoveWindowSubclass, DefSubclassProc), MRU lists (CreateMRUListW/AddMRUStringW/EnumMRUListW/FreeMRUList), by the ordinals comctl32 has always exported them under. Windows 2000's comctl32 5.81 has every one of these functions; what Windows XP's comctl32 5.82 adds is their NAMES (SetWindowSubclass is ordinal 410 on both), and the augmented comctl32 now exports those 25 names itself, pointing at its own code, as XP's does (`tools/augment_sysrepl_office.py` ORDINAL_NAMES; `test/xpnamestest.c` gives the same answers on XP and on Windows 2000). Office 2010's MSO.DLL subclasses its windows through GetProcAddress(comctl32, "SetWindowSubclass"), which found nothing before. ExComctl's earlier implementations of the same functions -- written on the belief that Windows 2000's comctl32 lacked them -- are gone: one implementation per process. In a program that has both libraries of common controls, Windows 2000's own and version 6.0, it makes **one image list good for both**, as on Windows XP (`excomctl_list*.c`: the handle of a list is an IImageList object for the one and its structure for the other; Office 2010's toolbar in Explorer kept the processor busy for ever without it; `test/imageliststest.c`, DEFERRED_LOWLEVEL.md B58) |
| ExShell  | shell32  | 48 | ITEMIDLIST (PIDL) manipulation, **ILCreateFromPath[A/W]**, **ILLoadFromStream/ILSaveToStream**, **OpenRegStream** (name exports routed to W2K's own code at stable ordinals), shell task allocator, IsUserAnAdmin, Win32DeleteFile, SHCreateDirectory, **SHTestTokenMembership** (Windows XP's; exported by the augmented shell32 by name), PathIsExe, IsNetDrive, IsLFNDrive, **SHCLSIDFromString** (strict brace-GUID parse → S_OK / CO_E_CLASSSTRING), **XP Shell Item: SHCreateShellItem** (IShellItem with every XP bind handler, IPersistIDList, IParentAndItem, IEnumShellItems), **SHCreateFileExtractIconW** (shell32 ordinal 743 on XP), **SHGetFolderPathAndSubDirW**. The augmented shell32 also gives **111 of Windows 2000's own ordinal-only functions Windows XP's names** -- IsUserAnAdmin, the ILxxx ID-list functions, SHAlloc/SHFree, SHChangeNotifyRegister/Deregister, Shell_GetImageLists, PickIconDlg, RestartDialog, SHCreateDirectory, ShellMessageBoxA/W, the shared memory, ... -- each checked to be the same function on both systems (the same ordinal, Windows 2000 SP4's own symbols naming it, the same argument bytes), so programs written for XP that import them by name start; this module's versions of those are no longer forwarded. **Windows XP's SFGAO_STREAM** (`exshell_attributes.c`): SHGetDesktopFolder and SHBindToParent repointed here (originals at aliases 1100 / 1101); the GetAttributesOf method of the shell's folder classes is pointed, in memory, at a routine that answers as Windows XP -- a folder is not a stream -- for every caller outside the Windows directory (Adobe Bridge CS4); `test/shellattrtest.c`; **SHLimitInputEdit, SHLimitInputCombo and SHGetAttributesFromDataObject** (747, 748, 750: `exshell_limitinput.c`, `exshell_dataobject.c`; B60), **Windows XP's delegate folders** (`exshell_delegatefolders.c`: shell extensions whose items stand among those of My Computer, the desktop, My Network Places and the Control Panel, by the methods of shell32's folder class pointed here in memory; `exshell_devicewatch.c`: My Computer shown anew when a portable device comes or goes; `test/delegatefoldertest.c`; B61). **A program that is running can refuse AutoPlay** (`exshell_autoplay.c`: SHCreateQueryCancelAutoPlayMoniker, and Explorer asks the running objects), `test/autoplaytest.c`, B71 |
| ExMsi | msi (Windows Installer 4.5) | 3 | **A package is told the Windows its program sees, so choosing the program is enough** -- Windows Installer's service installs for a program and follows it: the version comes from the process that called (ExRpcrt4), and reaches the package's properties VersionNT, WindowsBuild and ServicePackLevel the way Windows XP mends a package, by a transform of the compatibility database; what the installation starts gets it as a compatibility layer. A product keeps the Windows it was installed for when it is repaired, changed or removed. A package that nobody has chosen a Windows for and that refuses Windows 2000 is recognised by its launch conditions (`exmsi_following.c`, `exmsi_compatibility.c`, `exmsi_transform.c`, `exmsi_process.c`, `exmsi_analysis.c`, `exmsi_condition.c`; four imports of msi.dll in memory, its file is not touched; `test/packageversiontest.c`; DEFERRED_LOWLEVEL.md B53). Also two functions of Windows Installer 3.0 for machines without 4.5 |
| ExSetup  | setupapi | 25 | Windows XP SP3's setupapi code: **pSetupVerifyCatalogFile / pSetupInstallCatalog** (driver catalogs, obeying setupapi's global flags), **pSetupGetRealSystemTime** (the driver-signing policy channel), pSetupModifyGlobalFlags / pSetupSetGlobalFlags (embedded bits pinned), **Setup{Get,Set}NonInteractiveMode** on Windows 2000 setupapi's own flag, pSetupIsUserAdmin (access check), SetupUninstallOEMInfW / A and SetupVerifyInfFileW / A (Windows XP's VerifyDeviceInfFile and _VerifyFile over wintrust; B32), and setupapi's own SetupInstallFromInfSectionW / A repointed here for Windows XP's flags -- SPINST_ALL's Windows XP value and SPINST_COPYINF, the section installed in Windows XP's order with its CopyINF step (`exsetup_infsection.c`; B34), and the modules a section registers by Windows XP's rules, with its callback (`exsetup_registration.c`; B34, B60). The 34 functions Windows XP only renamed (`pSetupStringTable*`, `pSetupMalloc`, `pSetupGetFileTitle`, ...) are Windows 2000's own setupapi functions under a second name. Beside them stands **the co-installer for the device class Computer** (`exsetup_computertype.c`): Windows calls it when the computer type is changed in Device Manager, and ExWrapper's setup extends the system DLLs Windows has just put there (DEFERRED_LOWLEVEL.md B18) |
| ExTrust | wintrust | 5 | **Windows XP's catalog removal** -- **CryptCATAdminRemoveCatalog** (XP's rules over Windows 2000's own catalog store: the hash index rewritten without the catalog, the file deleted -- or set aside and deleted at the restart when in use --, a NULL name RPC_X_NULL_REF_POINTER) and **CryptCATAdminResolveCatalogPath** (XP's checks and MAX_PATH bound), exported by the augmented wintrust; **CryptCATAdminEnumCatalogFromHash** repointed (original at alias ordinal 1100) to XP's rule of passing by a catalog whose file is gone. Windows XP's package installer (update.exe, the Windows Imaging Component of .NET 3.0 / 4.0) removes the catalog of its INF with it (`modules/extrust/`, `test/catremovetest.c`, the same 25 answers as XP SP3; DEFERRED_LOWLEVEL.md B23). **The policy for drivers, DriverFinalPolicy,** and CryptCATAdminAddCatalog repointed (aliases 1101, 1102): a package signed for the Windows its setup program was given is good there (`extrust_driverpolicy.c`), and afterwards for Windows File Protection and Plug and Play, too, because the version is kept with the catalog (`extrust_catalogversion.c`); signature, chain and hashes are checked as before (`test/driverpolicytest.c`, DEFERRED_LOWLEVEL.md B60) |
| ExRpcrt4 | rpcrt4 | 13 | Office's and Windows Installer 4.5's XP rpcrt4 names (I_RpcExceptionFilter, I_RpcBindingInqLocalClientPID, **RpcServerInqCallAttributesW and A** -- a server asks who calls it (`exrpcrt4_callattributes.c`, B60) --, the extended error enumeration) and **RpcServerUnregisterIfEx** (Windows XP's: the interface unregistered, then its strict context handles destroyed on every connection-oriented and local association of Windows 2000's own runtime -- run down when asked, a handle a call holds when the call lets it go; the .NET Framework's WPF imports it: milcore.dll 3.0, WPFFontCache 4.0; `exrpcrt4_unregister.c`, `test/rpcunregistertest.c`; DEFERRED_LOWLEVEL.md B24), and for ExMsi the process whose call the service is answering (`ExRpcrt4CallingProcess`) |
| ExShlwap | shlwapi  | 27 | **SHRegGetValueW/A** (Windows XP SP3's own algorithm, reverse engineered and held to XP's shlwapi.dll by an emulator test of 100,000+ cases: the terminator(s) a string lacks, REG_EXPAND_SZ expansion only into a buffer that holds the unexpanded value, the SRRF_RT_* / SRRF_RM_* restrictions, SRRF_ZEROONFAILURE -- `exshlwap_regget.c`), **SHCreateStreamOnFileEx** (full file IStream reimplementation), **StrRetToBSTR**, **SHCreateThreadRef/SHReleaseThreadRef**, StrCmp*/StrToInt64Ex/StrCmpLogicalW, SHLoadIndirectString (with Internet Explorer 6 SP1 twelve of them are Internet Explorer's own, which the augmenter keeps). The cross-process shared memory (SHAllocShared/SHLockShared/SHUnlockShared/SHFreeShared), StrCmpC\*, IsCharSpaceW and GetAcceptLanguagesA/W are no longer served here: every shlwapi.dll ExWrapper augments has them at Windows XP's ordinals, and the augmented shlwapi gives those genuine functions XP's names (this module's versions lacked Windows' block header, so a block from Explorer was read from the wrong place; they stay exported only for the restart that completes an upgrade) |
| ExMsvcrt | msvcrt   | 93 | **exported by the augmented msvcrt.dll for every program** (MinGW and MinGW-w64 programs above all: their stdio reaches stdin/stdout/stderr through `__iob_func`, so on Windows 2000 they did not start): the seven locale/stdio accessors below, **`_strtoi64`/`_strtoui64`** (Windows XP's `_strtoxq`: the locale's character classes, ERANGE and the clamped value), the **`_aligned_malloc` family** (XP's block layout on the C runtime's own heap, EINVAL for a bad alignment or offset) and **`_vscprintf/_vscwprintf/_scprintf/_scwprintf`** (the length the C runtime's own printf engine produces, so a buffer sized by them always fits); **`_wcstoi64`/`_wcstoui64`** (Windows XP's `_wcstoxq`, with the decimal digits of every script XP's `_wchartodigit` knows -- Arabic-Indic, Devanagari, Thai, fullwidth, ...) and **`_wtof`** (XP's: wcstombs and atof), which Office's licensing service imports, **`_wcserror`/`__wcserror`** and **`_resetstkoflw`** (XP's); **the third round, Windows XP SP3's own msvcrt code, exported by the augmented msvcrt.dll** (DEFERRED_LOWLEVEL.md E3): **`_snscanf`/`_snwscanf`/`_cwscanf`** (Windows XP's formatted-input engines `_input` / `_winput` and the console's, ported; `exmsvcrt_input.c`), **`_putwch`/`_cputws`/`_cwprintf`/`_getwch`/`_getwche`/`_ungetwch`/`_cgetws`** (XP's console code, `exmsvcrt_conio.c`), **`__crtCompareStringW`/`__crtGetStringTypeW`/`__crtLCMapStringW`** (XP's NLS wrappers, `exmsvcrt_locale.c`); the seven accessors `__iob_func`/`__pctype_func`/`___mb_cur_max_func`/`___lc_codepage_func`/`___lc_handle_func`/`___setlc_active_func`/`___unguarded_readlc_active_add_func` (forwarded to W2K msvcrt's own data exports); `_set_SSE2_enable` is ExWrapper's own and not exported (OPEN) |
| ExAdvapi | advapi32 | 213 | **MD4/MD5/SHA-1 (9): MD4Init/Update/Final, MD5Init/Update/Final, A_SHAInit/Update/Final, exported by the augmented advapi32** (Windows XP SP3's code: its context layouts, its update loop -- whole blocks straight from an aligned buffer, through the context's block from a misaligned one --, MD5Final and MD4Final clearing the block, A_SHAFinal starting the context again; held to XP's advapi32 byte for byte in the CPU emulator, `test/host/exadvapi_hash_hosttest.py`), **SystemFunction036 (RtlGenRandom)** via CryptoAPI, **RegSaveKeyExW / A, exported** (Windows XP's code, `exadvapi_savekey.c`: REG_STANDARD_FORMAT and REG_LATEST_FORMAT through Windows 2000's own RegSaveKey -- hive version 1.3, the newest Windows 2000 has -- and REG_NO_COMPRESSION and every other format through Windows XP's path: the file created, the merged class key refused, SeBackupPrivilege, the format, the master hive and the hive roots as XP's kernel places them), **IsTokenUntrusted** and the **CodeAuthz names** exported too, **Credential Manager (11): CredWriteW/A, CredReadW/A, CredEnumerateW/A, CredDeleteW/A, CredFree, CredRenameW/A** (DPAPI-encrypted per-user registry store), **Event Tracing control (8): QueryTraceW/A, StopTraceW/A, UpdateTraceW/A, FlushTraceW/A** (forward to W2K's own ControlTrace with the XP-era control codes, RE-confirmed QUERY=0/STOP=1/UPDATE=2/FLUSH=3), **credential marshaling (6): CredMarshal/CredUnmarshal/CredIsMarshaledCredentialW/A** (the `@@`-prefixed base64 codec, alphabet `A–Za–z0–9#-`), **Safer / Software Restriction Policy level objects (6): SaferCreateLevel/SaferCloseLevel/SaferGetLevelInformation plus the engine-internal CreateCodeAuthzLevel/CloseCodeAuthzLevel/GetInformationCodeAuthzLevelW twins** (lock-free level table; create/close/query scope and level ids, language-neutral; the three public Safer names are forwarded from the augmented advapi32 so Windows Installer 4.5 — which resolves them by name via GetProcAddress — reaches them), **SaferComputeTokenFromLevel / ComputeAccessTokenFromCodeAuthzLevel, exported by the augmented advapi32** (Windows XP's code, `exadvapi_safertoken.c`: the token each of Windows XP's five levels gives -- deny-only groups, DISABLE_MAX_PRIVILEGE, restricting SIDs, owner, the default DACL's added ACEs, the Safer flags -- with SAFER_TOKEN_NULL_IF_EQUAL, MAKE_INERT, COMPARE_ONLY and Safe Mode as on XP; Windows Installer 4.5 starts every EXE custom action with its token, so without it every EXE custom action failed with 1721; DEFERRED_LOWLEVEL.md B29, `test/safertokentest.c`), **GetTokenInformation (TokenSandBoxInert compatibility)** (behavioral redirect: forwards every Windows 2000-supported token class straight to the genuine routine and answers only the XP-era TokenSandBoxInert class — which W2K rejects with ERROR_INVALID_PARAMETER — with the W2K-correct value, since W2K has no Software Restriction Policy subsystem; this lets MSI 4.5's SRP trust check complete instead of aborting the install), **IsTokenUntrusted** (faithful self-access AccessCheck test, all on W2K security primitives), **the Credential Manager's internal helpers (4): CredpConvertCredential, CredpConvertTargetInfo, CredpEncodeCredential, CredpDecodeCredential** (undocumented XP exports Windows XP's credui.dll imports: one-block copies of a CREDENTIAL / CREDENTIAL_TARGET_INFORMATION with Unicode⇄ANSI conversion through ntdll's counted-string routines -- the system code page, double-byte systems included -- and the secret encrypted or decrypted in place with RtlEncrypt/DecryptMemory's cross-process option, 8-byte padded; Windows XP's exact block layout and its answers for caller memory that cannot be read, held to XP's own advapi32 on the target), **well-known SIDs (2): CreateWellKnownSid, IsWellKnownSid** (complete WELL_KNOWN_SID_TYPE table through the XP range, incl. the service accounts WinLocalServiceSid→S-1-5-19 and WinNetworkServiceSid→S-1-5-20; byte-for-byte identical to native, cross-checked), **service-account name resolution (5): LookupAccountNameW/A, LookupAccountSidW/A and LsaLookupSids, repointed by the augmented advapi32** (originals at aliases 1170..1174; `exadvapi_sid.c`: S-1-5-19/20 ↔ "LOCAL SERVICE" / "NETWORK SERVICE" and Windows XP's short names "LocalService" / "NetworkService", alone or after the authority, in the system's own spelling of "NT AUTHORITY" -- which W2K's own LSA cannot -- with XP's buffer sizes, measured on XP; every other account to Windows 2000's own. The RPC runtime resolves a server's account for mutual authentication with LookupAccountNameW, so WPF 4's font cache client, which names "LocalService", failed with 0x80070534 before; LsaLookupNames / LsaLookupSids merge Windows 2000's answer for a mixed batch; `test/acctnametest.c`), **ExRegisterServiceAccounts** (writes the XP ProfileList footprint so LocalService/NetworkService appear in the W2K registry: ProfileImagePath `%SystemDrive%\Documents and Settings\{LocalService,NetworkService}` as REG_EXPAND_SZ, measured from native XP, plus the account SID/Flags/State and profile directories; **the profiles as Windows XP's userenv makes and loads them** -- the folder's own DACL, Default User's system folders, the hive's security and the policy keys' (SetupNewHive, SecureUserKey), the per-user classes hive UsrClass.dat at HKEY_USERS\<SID>_Classes with Software\Classes linked to it -- so the account owns and writes its profile and has a Local AppData (WPF's font cache; `exadvapi_svcprofile.c`, `test/svcprofiletest.c`)), **service-account token factory (2): ExCreateServiceAccountToken, ExQueryServiceAccountTokenLayout** (the LSA-equivalent path that builds a LocalService/NetworkService primary token via NtCreateToken — user SID, the well-known service logon LUID 0x3e5/0x3e4, the Everyone/Users/SERVICE/Authenticated-Users/LOCAL/logon-SID group set and the XP privilege set, all from SIDs/LUIDs/privilege-names so it is language-independent; minting requires the account's LSA logon session and SeCreateTokenPrivilege, exactly as on real Windows, and the composition is independently inspectable), **LogonUser foundation (5): LogonUserW/A, LogonUserExW/A, ExIsServiceAccountNameW** (brings XP's service-account logon to W2K at the exact layer XP uses — recognizes LocalService/NetworkService by a privilege-free, locale-aware name match and logs them on passwordlessly through the ExW2kSvc LSA package, forwarding every other account to the real advapi32), **LogonUserExW / LogonUserExA, exported by the augmented advapi32** (Windows XP's LogonUserCommonW / L32pLogonUser: XP's provider and logon-type rules, one untrusted LSA connection, MSV1_0's interactive or network block, the profile buffer, the logon SID and the quota limits back to the caller -- Windows 2000's LSA serves the logon to TCB holders only; DEFERRED_LOWLEVEL.md B25, `test/logonuserextest.c`), **service-account host (5): ExServiceAccountHostEnumEntryW / LaunchAll / ServiceName, ExInstallServiceAccountHostW, ExUninstallServiceAccountHost** (the brains of the ExSvcHost.exe bridge service — reads the registry config of programs to run as LocalService/NetworkService and launches each via the package, plus the LocalSystem auto-start service install/uninstall; see ExSvcHost.exe below) ; **QueryTrace / StopTrace / UpdateTrace / FlushTrace (A and W)**, XP's shorthands for ControlTrace, now exported by the augmented advapi32 (Steam's steamservice.dll imports StopTraceA), **SetServiceStatus / RegisterServiceCtrlHandlerExW / RegisterServiceCtrlHandlerExA with Windows XP's SERVICE_ACCEPT_SESSIONCHANGE** (the augmented advapi32 repoints the three here, originals at ordinals 1160..1162: Windows 2000's service controller refuses the bit, so AnyDesk's service never left SERVICE_START_PENDING; the status goes on without it, and a service that accepts it gets SERVICE_CONTROL_SESSIONCHANGE with XP's event codes, its HandlerEx calls serialised as XP's dispatcher serialises them -- `exadvapi_svcsession.c`, `test/svcsessiontest.c`), **the machine's sessions through wtsapi32 without a terminal server (4): WTSEnumerateSessionsW/A, WTSQuerySessionInformationW/A** (redirected by the augmented wtsapi32, Windows 2000's own kept at aliases 1100..1103 for other servers and Terminal Services: Windows 2000 Professional's winsta.dll refuses every WinStation call with ERROR_APP_WRONG_OS -- AnyDesk "Could not enumerate sessions (1151)" -- and here the console session gets Windows XP's answers to every class and refusal, its user and state from ExWinlogon's record -- `exadvapi_wtssession.c`, `test/wtssessiontest.c`), **the service controller serves programs while Windows is still starting the automatic services** (`exadvapi_servicestart.c`, in services.exe, called by ExCompat before the controller's own code runs: Windows 2000 and Windows XP let every StartService wait until the last automatic service has reported in -- half a minute where the network is slow to answer, and the network icon next to the clock, Explorer's, waited for it; here a request joins the automatic start, in the pause of the controller's own start loop, and what services announce to the Server service no longer holds the controller up; DEFERRED_LOWLEVEL.md "The service controller serves programs while Windows starts", `test/servicejointest.c`, `test/host/exadvapi_servicestart_hosttest.py`) **and tells WMI what happens to the services** (`exadvapi_serviceevents.c`, in services.exe as well: `MSFT_SCMEvent` and the 33 classes derived from it, as Windows XP's controller sends them -- a service is started, stopped or paused, and by whom; it runs, it does not start, it ends with an error, it dies; DEFERRED_LOWLEVEL.md A34, `test/xpwmiclassestest_services.c`, `test/host/exadvapi_serviceevents_hosttest.py`), **and nobody waits for a program that listens to WMI and does not answer** (`exadvapi_wmidelivery.c`, in services.exe as well: what a listener is told waits in a queue of its own, as in Windows XP's kernel; Windows 2000's WMI service calls each listener on the thread of whoever registers a trace provider -- Office's DLLs do as they are loaded -- and one hanging program had held up Explorer and every other; DEFERRED_LOWLEVEL.md B47, `test/traceendingtest.c`, `test/host/exadvapi_wmidelivery_hosttest.py`), **event tracing and the WMI client as in Windows XP** (`exadvapi_tracemessage.c`, `exadvapi_tracewriter.c`: TraceMessage(Va), TraceEvent and TraceEventInstance with the process and an event's own time; `exadvapi_etw.c`: ControlTrace with a flush, QueryAllTraces with room for 64 sessions; `exadvapi_tracestart.c`: StartTrace, EnableTrace and UpdateTrace -- a session's name belongs to one session, its file has the whole path, a provider is told only of sessions there are, and with EVENT_TRACE_FILE_MODE_NEWFILE a session writes one file after the other (`exadvapi_tracefiles.c` and ExSvcHost.exe); `exadvapi_traceevents.c`, `exadvapi_traceconsumer.c`, `exadvapi_tracecursor.c`: Windows XP's whole reader of trace files and live sessions -- OpenTrace, ProcessTrace, CloseTrace and the buffer and cursor functions -- because Windows 2000's stops at a message; `exadvapi_wmiclient.c`: WmiQueryAllDataMultiple, WmiQuerySingleInstanceMultiple, WmiReceiveNotifications, blocks opened for their events; the augmented advapi32 repoints the names Windows 2000 has, its own kept at the ordinals 1180..1196; `test/xptracetest.c`; DEFERRED_LOWLEVEL.md B5), **LsaLookupNames2, exported by the augmented advapi32** (Windows XP's: account names to whole SIDs; it asks the server of the policy with the newer procedure and an older server, Windows 2000's for one, with the older; .NET programs that see Windows XP translate names with it; `exadvapi_lookupnames.c`, `test/acctnametest.c`; DEFERRED_LOWLEVEL.md B9); **Windows XP's rules for stored credentials** (`exadvapi_credname.c`, `exadvapi_credstore.c`: what a target may be called -- netapi32's CredpValidateTargetName --, credentials that end with the session, CredGetSessionTypes, CredProfileLoaded; `test/xpcredentialtest.c`; B67); **the software restriction policies** (`exadvapi_saferidentify.c`, `exadvapi_saferpolicy.c`, `exadvapi_saferevent.c`: SaferIdentifyLevel, SaferRecordEventLogEntry, the log file; `test/saferpolicytest.c`; B68); **idle tasks** (`exadvapi_idletask.c`: RegisterIdleTask, UnregisterIdleTask, ProcessIdleTasks, kept by ExSvcHost; `test/idletasktest.c`; B69); and winsta's **WinStationIsHelpAssistantSession and RemoteAssistancePrepareSystemRestore** (`exadvapi_helpassistant.c`; B72) |
| ExGdi    | gdi32    | 63 | **GdiGetBitmapBitsSize, exported by the augmented gdi32** (Windows XP SP3's code: core and info headers, the compressions it computes and the ones it takes biSizeImage for, its signed 32-bit arithmetic; held to XP's gdi32 in the CPU emulator, `test/host/exgdi_bitssize_hosttest.py`), bitmap/brush attribute side-tables (not exported: Windows XP's Set/ClearBitmapAttributes make a stock object in win32k, which this table is not -- DEFERRED_LOWLEVEL.md E2); **Windows XP's DirectDraw / Direct3D kernel entry points DdEntry1..56** -- what Windows XP's `d3d8thk.dll` imports, so Windows XP SP3's own DirectX 9.0c core (`d3d9.dll`, `d3d8.dll`, `d3d8thk.dll`, from the user's XP SP3 media) runs on Windows 2000: each enters Windows 2000 gdi32's own system call of the same win32k service (Windows 2000's kernel has all 56, numbered two below XP's), after the loaded gdi32 is checked against the service table once; the augmented gdi32 forwards the 56 names. Held to Windows XP's gdi32 in one emulator by `test/host/exgdi_ddentry_hosttest.py`, and on the target by `test/d3d9test.c` (the kernel road, Direct3D 9 and 8). Imports kernel32 only for it |
| ExWsock  | ws2_32, iphlpapi, msafd | 44 | **Windows XP's getaddrinfo / GetAddrInfoW / freeaddrinfo / getnameinfo / GetNameInfoW** (ws2_32: Windows XP SP3's own algorithm -- its argument checks and error codes, the services database, numeric hosts read by Windows XP's RtlIpv4StringToAddress, IPv6 literal names, lookups through Windows 2000's own name space providers; `exwsock_addrinfo.c`; Steam's client resolves its servers with it), **GetAdaptersAddresses and NhGetInterfaceNameFromDeviceGuid** (iphlpapi: Windows XP SP3's own algorithm -- every adapter of the adapter list, then the loopback interface Windows XP always lists, with their unicast addresses, multicast groups, DNS suffix and servers, Network Connections names and Windows XP's packing, over Windows 2000's own data; `exwsock_adapters.c`; Steam's client asks it at start-up), **Windows XP's Network Location Awareness name space (NS_NLA)** (the name space provider XP's mswsock.dll is -- `exwsock_nla.c`, registered by the installer in Winsock's catalog as XP has it, "Network Location Awareness (NLA) Namespace" -- with its client of the NLA service ExSvcHost runs: the networks the machine is connected to, named after their DNS suffix or subnet, with XP's NLA_INTERFACE / NLA_CONNECTIVITY blobs, what changed since the last enumeration, friendly names for the user and for all users; Chromium -- Steam's browser -- asks it whether there is a network), **WSANSPIoctl** (Windows XP's argument checks over Windows 2000's own name space queries, `exwsock_nsquery.c`: SIO_NSP_NOTIFY_CHANGE by event, APC, completion port or window message; the augmented ws2_32 forwards it; a lookup notified of a change goes back to the provider that reported it, as XP's ws2_32 does, kept so on Windows 2000's own lookup object -- ws2_32's own exports are never repointed: WSAStartup checks 106 of them are its own functions; Office's document cache CSI.DLL calls it too), **GetBestInterfaceEx** (iphlpapi; Outlook's MAPI layer: IPv4 and IPv4-mapped destinations answered by Windows 2000's GetBestInterface, other IPv6 destinations ERROR_NOT_SUPPORTED as on an XP without an IPv6 stack), **the ICMP echo functions Windows XP moved into iphlpapi (11): IcmpCreateFile, IcmpCloseHandle, IcmpSendEcho, IcmpSendEcho2, IcmpParseReplies, the IPv6 Icmp6CreateFile / Icmp6SendEcho2 / Icmp6ParseReplies, and the older register_icmp / do_echo_req / do_echo_rep** (Windows XP SP3's own code, `exwsock_icmp.c`: the same requests to the TCP/IP driver as Windows 2000's icmp.dll makes, with XP's handling of a request the driver completes later; IPv6 fails as on an XP without IPv6, which Windows 2000 is) , **Windows XP's ConnectEx / DisconnectEx / SO_UPDATE_CONNECT_CONTEXT in the TCP/IP provider** (the augmented msafd.dll forwards WSPStartup to ExWsock, which answers the two extension GUIDs and the option the way XP's mswsock does, over Windows 2000's afd.sys -- `exwsock_extensions.c`; Steam), **Windows XP's TCP/UDP owner tables (20): GetExtendedTcpTable / GetExtendedUdpTable in every class, AllocateAndGet{Tcp,Udp}ExTable[2]FromStack, Get{Tcp,Udp}ExTable2FromStack, GetOwnerModuleFrom{Tcp,Udp}[6]Entry, Get{Tcp,Udp,Ip,Icmp}StatisticsEx and Get*StatsFromStackEx** (XP SP3's iphlpapi code; the owning process of each endpoint from the handle tables -- afd's address handles -- since Windows 2000's stack records it but does not report it; `exwsock_tcptables.c`, `exwsock_tcpstack.c`, `exwsock_tcpowner.c`; Steam's client imports GetExtendedTcpTable), **CancelIPChangeNotify** (iphlpapi: Windows XP's request to the IP driver, IOCTL_IP_CANCEL_CHANGE_NOTIFY, on iphlpapi's own change-notification handle; ExNtos.sys answers it in front of Windows 2000's IP driver, and the notification ends with ERROR_OPERATION_ABORTED as on XP; Steam's client and Chromium look it up; `exwsock_notify.c`) |
| ExUser   | user32   | 81 | GetWindowRgnBox, **DisableProcessWindowsGhosting** (exported by the augmented user32 for every program: Windows 2000 has no window ghosting to opt out of; MPC-HC's crash reporter imports it), BroadcastSystemMessageExA/W, PrintWindow, IsWinEventHookInstalled, **IsGUIThread** (Windows XP's answer: XP SP3 tests the address of the TEB's client information, never NULL, so TRUE for every thread, and never converts one here; AnyDesk imports it; `test/fibertest.c`), **WTSRegisterSessionNotification / WTSUnRegisterSessionNotification** (XP's checks; WM_WTSSESSION_CHANGE posted to the registered windows for the logons, logoffs, locks and unlocks ExWinlogon records -- `exuser_session.c`, `test/svcsessiontest.c`); **Windows XP's raw input** (`exuser_raw*.c`: GetRawInputDeviceList, GetRawInputDeviceInfoA/W, RegisterRawInputDevices, GetRegisteredRawInputDevices, GetRawInputData, GetRawInputBuffer, DefRawInputProc -- SDL2, which Steam's client imports; the devices from the Plug and Play manager, a mouse's records from its class driver itself, copied by ExNtos.sys (`exuser_rawpointer.c`: the counts it sent at any pointer speed, positions, which mouse), the keyboard's from Windows 2000's low-level hook, delivered by XP's rules, RIDEV_NOLEGACY / CAPTUREMOUSE / NOHOTKEYS, HID devices read directly; a program's own low-level keyboard hook left out while it reads the raw keyboard, as XP does (`exuser_keyhook.c`); `test/rawinputtest.c` gives XP SP3's 33 answers); **GetLayeredWindowAttributes** (`exuser_layered.c`, with user32's SetLayeredWindowAttributes redirected to record what it reports; Chromium Embedded); **Windows XP's extended window style WS_EX_COMPOSITED** (`exuser_composited.c`: user32's CreateWindowExW/A, GetWindowLongW/A, SetWindowLongW/A, GetWindowInfo and SetParent repointed here by the augmented user32, the originals at ordinal-only aliases; XP's creation rules -- dropped under a composited ancestor, refused for a CS_CLASSDC / CS_PARENTDC class -- the style recorded with the window and reported back by every process; Google Chrome 49 creates its menus and bubbles with it; `test/compositedtest.c`); **Windows XP's class style CS_DROPSHADOW and its drop shadow** (`exuser_dropshadow.c`: RegisterClass(Ex)W/A, UnregisterClassW/A, GetClassInfo(Ex)W/A, GetClassLongW/A and SetClassLongW/A repointed here, as Windows 2000's user32 refuses the bit with ERROR_INVALID_PARAMETER -- Chrome 49's menus crashed on it; the shadow is Windows XP's win32k shadow, reverse-engineered: a SysShadow layered window under the owner, its alpha shapes and region shadows, shown, moved, resized, re-ordered and hidden with the owner by XP's rules, and only when "Show shadows under menus" is on (SPI_GETDROPSHADOW, which Windows 2000 already stores); `test/dropshadowtest.c`), **SystemParametersInfoW / A with Windows XP's six per-user DWORD parameters** (`exuser_sysparams.c`: actions 0x2008..0x2013 -- ClickLockTime, the ClearType font-smoothing type, contrast and orientation, the focus border width and height -- repointed here, Windows 2000's originals at aliases 1123 / 1124: Windows 2000's refuses them, so WPF 4's DirectWrite could build no rendering parameters and no WPF 4 window rendered (WGXERR_UCE_RENDERTHREADFAILURE); XP's GET and SET rules measured on XP, its values under Control Panel\\Desktop, a change without SPIF_UPDATEINIFILE kept in a volatile key until logoff, WM_SETTINGCHANGE as XP sends it; `test/sysparamtest.c`), **IsWindowInDestroy, exported by the augmented user32** (`exuser_windowstate.c`: the WFINDESTROY bit Windows 2000's win32k sets in the window as XP's does, read through Windows 2000's GetWindowLong(GWL_WOWWORDS); Windows XP's Text Services Framework, msctf.dll, imports it), **CreateIconIndirect with Windows XP's 32-bpp alpha icons and cursors, repointed here by the augmented user32** (`exuser_alphaicon.c`, the original at alias 1125: an alpha icon -- one plane, 32 bits per pixel, any non-zero alpha byte, as Windows XP's ProcessAlphaBitmap decides -- is made with the mask its alpha channel implies, since Windows 2000's pointer cannot blend per pixel; Adobe Photoshop CS4's tool cursors; `test/alphaicontest.c`), **icons by number that only Windows XP's shell32.dll has** (`exuser_shellicons.c`: PrivateExtractIconsW / A and PrivateExtractIconExW / A repointed here, the originals at aliases 1155 to 1158; the pictures are ExWrapper's own, in ExShell.dll; B61), **Windows XP's versioned window classes** (`exuser_versionedclass.c`, `exuser_dialogtemplate.c`: the class names of side-by-side assemblies kept apart by version, as Windows XP's user32 and win32k keep them -- RegisterClass(Ex), CreateWindowEx (a class nobody registered yet is registered at its first use by the DLL the context names -- RegisterClassNameW, or the DLL's own initialisation, as Common Controls 6.0 registers its classes in its DllMain: on Windows XP the program loads the DLL first, Office 2010's mso.dll after FindActCtxSectionStringW, a name Windows 2000's kernel32 must not export, so Excel and Publisher started for automation otherwise stopped at "Not enough memory", DEFERRED_LOWLEVEL.md B44), UnregisterClass and GetClassInfo(Ex) map a name through the calling thread's activation context to "<assembly version>!<class>"; GetClassNameW/A, RealGetWindowClass(W/A) and GCW_ATOM give the plain name and its atom; FindWindow(Ex)W/A compare plain names; the ten dialog functions hand Windows 2000's dialog manager the template with its classes mapped; repointed here by the augmented user32, originals at aliases 1126-1145. Windows 2000's comctl32 5.81 and Common Controls 6.0 now live in one process without taking each other's class names -- Windows Explorer's folder windows had lost their toolbar icons and their file lists (DEFERRED_LOWLEVEL.md B43); `test/versionedclasstest.c`: VCLSTEST and VCLSMIX give XP SP3's 19 answers, VCLSLAZY the first-use registration); **winsta's WinStationRegisterConsoleNotification and WinStationUnRegisterConsoleNotification** (`exuser_session.c`: one counted list with wtsapi32's two; `test/consolenotificationtest.c`; B72) |
| ExOle    | ole32    | 6 | CoFreeUnusedLibrariesEx, **CoGetProcessIdentifier** (stable per-process GUID, minted once via CoCreateGuid and cached), **CoRegisterInitializeSpy / CoRevokeInitializeSpy** (XP's per-thread IInitializeSpy chain), **StgCreateStorageEx / StgOpenStorageEx with Windows XP's STGOPTIONS version 2** — the augmented ole32 redirects both here (genuine routines at the ordinal-only aliases 1100 / 1101). Windows 2000 knows version 1 of the block only and refuses version 2 (XP's, with `pwcsTemplateFile`) with STG_E_INVALIDPARAMETER; Publisher 2010 creates every publication's scratch compound file with it. A version-2 call is checked as XP checks it, in XP's order (`exole_stgcheck.c`, reproduced from XP SP3's ole32 5.1.2600.5512 and run against XP's own code by `test/host/exole_storage_hosttest.py`), then handed to the genuine routine as the version-1 equivalent; opening, the sector size is reported back into the caller's block. A template file that is EFS-encrypted gives the new compound file its encryption as on XP — created as XP creates it, encrypted with Windows 2000's own DuplicateEncryptionInfoFile, an empty compound file written into it, then opened in the caller's mode (STGM_DELETEONRELEASE with such a template is refused: the one documented difference). Every other call goes to the genuine routine unchanged |
| ExOleaut | oleaut32 | 79 | **Windows XP's 64-bit integer OLE Automation (VT_I8 / VT_UI8)** — the 55 conversion entry points XP added (VarI8FromStr, VarUI8FromR8, VarBstrFromI8, VarCyMulI8, …; forwarded by name and at XP's own ordinals 329/333-349/360-379/425-441) and XP's handling of the two types in **VariantClear / VariantCopy / VariantCopyInd / VariantChangeType(Ex)**, **DispCallFunc** (64-bit arguments and results) and the **SafeArray** routines (arrays of VT_I8/VT_UI8/VT_INT_PTR/VT_UINT_PTR; arrays of VARIANTs holding 64-bit values: destroy, copy, put/get element, redim), reverse-engineered from XP SP3's oleaut32 5.1.2600.5512 (its rounding, ranges and quirks kept; five XP defects that produce wrong numbers corrected and documented). The augmented oleaut32 redirects those Variant/SafeArray/DispCallFunc exports here, and a request with no 64-bit value goes to the genuine Windows 2000 routine (kept at ordinal-only aliases 1100..1122) unchanged — except that every vector from SafeArrayCreateVector records its element type, as XP's does (Windows 2000's recorded none, so SafeArrayGetVartype failed on them). SharePoint Workspace needs it: it clears a VT_UI8 VARIANT at start-up and ends itself when Windows 2000 refuses. Plus **SetOaNoCache** (ordinal 327 — XP's switch that turns the BSTR cache off; the redirected SysAllocString* / SysReAllocString* / SysFreeString then use the COM task allocator directly), which Firefox-family browsers such as Mypal 78 import by ordinal. Held to XP by `test/oleauti8test.c`, which runs every case through XP's own DLL and ours in one process on Windows 2000 |
| ExUrlmon | urlmon   | 5 | **Internet Explorer's feature control** -- **CoInternetSetFeatureEnabled / CoInternetIsFeatureEnabled / CoInternetIsFeatureEnabledForUrl / CoInternetFeatureSettingsChanged**, which came with Windows XP SP2 and which no Internet Explorer for Windows 2000 has (Outlook's Social Connector imports it statically and does not load without it): Windows XP SP3's per-process, per-thread and per-zone settings, its defaults inside and outside Internet Explorer's own processes, the four FeatureControl registry keys in XP's order with Security_HKLM_only, each read through SHRegGetValueW exactly as XP reads it, the URL actions asked of the machine's own security manager -- reverse engineered from XP SP3's urlmon.dll and held to it, running beside it on XP's own shlwapi.dll in an emulator over thousands of registries and call sequences (`test/host/exurlmon_hosttest.py`), and **CoInternetIsFeatureZoneElevationEnabled**, which Windows Presentation Foundation asks before a page follows a link into a zone with more rights, with Internet Explorer's question to the user in Windows' language (`exurlmon_zonequestion.c`) |
| ExCrypt  | crypt32  | 6 | **Windows XP's crypt32 behaviour** — **CryptProtectData** with XP's optional description (Windows 2000 refuses a NULL one with ERROR_INVALID_PARAMETER; XP stores an empty one: the augmented crypt32 redirects it here, the genuine routine kept at the ordinal-only alias 1100) — SharePoint Workspace protects its new account's secrets with no description, and without it its account wizard ends in "An account could not be created." — and the **binary ⇄ text conversions XP added, CryptBinaryToStringA/W and CryptStringToBinaryA/W** (Base64 with or without PEM headers, hex dumps with addresses and ASCII, the "any" formats; forwarded by name and at XP's own ordinals 1131/1132/1218/1219), which MSO.DLL — loaded by every Office application — delay-imports. Reverse-engineered from XP SP3's crypt32 5.131.2600.5512 with its quirks kept and two defects corrected (a NUL written past the caller's buffer, a binary decode that read past its input); held to XP's own code by `test/host/excrypt_strings_hosttest.py`, which runs both DLLs in one emulator (51886 cases identical apart from the two corrections), and on Windows 2000 by `test/crypt32test.c` |
| ExNls    | kernel32 (locale functions) | 59 | **Windows XP's invariant locale** (`LOCALE_INVARIANT`, 0x007F) for the 30 locale functions the augmented kernel32 redirects here (CompareString, LCMapString, GetLocaleInfo, IsValidLocale, GetStringTypeEx, the number/currency/date/time formatting functions, GetCalendarInfo, the format and calendar enumerations; W and A; and GetStringTypeA; originals at kernel32's ordinal-only aliases 1102..1131). Every other locale goes to the original untouched; the invariant locale sorts, case-maps (LCMapString's flags untouched: Windows 2000 has XP's linguistic casing natively) and classifies with Windows' default table (as English, 0x0409), answers with Windows XP's own data and contract, and formats with its own formats and English names. Windows Vista's locale names, named-locale functions and preferred UI languages (21 new kernel32 exports: LocaleNameToLCID .. GetNLSVersionEx, Get/SetThreadPreferredUILanguages and the user and system lists): a name becomes the LCID Vista gives it and Windows 2000's own LCID worker answers, with Vista's argument checks in Vista's order; Vista SP2's data (`exnls_vista_locales.c`, generated from its locale.nls) for the names, neutral languages and the types Windows 2000 has no field for; the thread's preferred UI languages in a TLS slot. Windows Vista's FindNLSString / FindNLSStringEx: Vista SP2's search code over the sort tables Windows 2000's own CompareStringW maps for the locale (`exnls_sorttables.c` lets the genuine CompareStringW create the locale's section, then maps the same named sections read-only). Windows Vista's linguistic flags for CompareStringEx / LCMapStringEx (`exnls_linguistic.c`: Vista's flag checks; NORM_LINGUISTIC_CASING sorts with the locale's own sort; LINGUISTIC_IGNORECASE / LINGUISTIC_IGNOREDIACRITIC through ports of Vista SP2's LongCompareStringW, `exnls_compare.c`, and MapSortKey, `exnls_sortkey.c`, over the same tables; every other request unchanged to Windows 2000's own routines). Windows Vista's CompareStringOrdinal (`exnls_ordinal.c`: Vista's kernel32 and ntdll code over Windows 2000's own RtlUpcaseUnicodeChar) and its enumerations with an lParam (`exnls_enumex.c`: Windows 2000's enumerations by LCID, the lParam carried in a per-thread chain of contexts whose innermost sits in a second TLS slot, taken on first use), and its duration formatting (`exnls_duration.c`). A module of its own because csrss.exe loads user32/gdi32, which import these functions: ExNls imports kernel32 alone and does nothing in DllMain but look up the originals and allocate that TLS slot (freeing a thread's list at DLL_THREAD_DETACH). Office 2010's licence client (licence type) and COM loader ("mscoree.dll") compare with it. Held to Windows XP SP3's recorded answers (`test/nlsinvariant_xp.h`) by `test/host/exnls_hosttest.py` and `test/nlsinvarianttest.c`, the Vista functions by the same host test and `test/vistanlstest.c` |
| ExDbghelp | dbghelp (minidumps) | 2 | **Windows XP's minidump writer and reader** (MiniDumpWriteDump, MiniDumpReadDumpStream), which Windows 2000's dbghelp.dll lacks; the augmented dbghelp forwards both names here. Windows XP's error reporting (faultrep.dll) and Office's crash reporter (DW20.EXE) look them up and wrote no minidump without them. Reverse engineered from XP SP3's dbghelp 5.1.2600.5512: the generator (`exdbghelp.c`, `_gather.c`, `_memory.c`, `_write.c`, each routine naming the XP function it comes from) runs on the live-system provider XP's dbghelp uses on Windows 2000 (`exdbghelp_system.c`: Toolhelp threads, psapi modules, version resources, handle enumeration through ntdll), so the file is XP's byte for byte (on-target comparison with XP's own DLL, `test/minidumptest.c`; host model test of all 2048 dump types and the failure paths, `test/host/exdbghelp_hosttest.py`) |
| ExSpool  | winspool.drv | 4 | **Windows XP's printer DEVMODE check** -- **IsValidDevmodeW / IsValidDevmodeA**, which Windows 2000's winspool.drv does not have: TRUE when a DEVMODE is consistent with the size of the buffer it came in (the fixed header present, dmSize + dmDriverExtra inside the buffer, driver data after a DWORD-aligned public part, every field claimed in dmFields inside dmSize), FALSE with ERROR_INVALID_DATA otherwise; a device or form name without a NUL gets one in its last character, as on XP; memory XP's exception handler would catch answers STATUS_ACCESS_VIOLATION. Office 2010's MSO.DLL looks IsValidDevmodeW up in winspool.drv (Word, Excel, PowerPoint, Publisher) and checks the printer DEVMODE stored in a document with it before printing. The augmented winspool.drv forwards both names here. Reverse engineered from XP SP3's winspool.drv 5.1.2600.5512 (its field table byte for byte); held to XP's own functions by `test/host/exspool_hosttest.py` (53,000+ cases in one emulator: result, last error and the whole buffer identical) and on Windows XP and Windows 2000 by `test/devmodetest.c` (read-only and unreadable pages included). **Windows XP SP2's AddPrinterDriverEx flag APD_COPY_FROM_DIRECTORY** (`exspool_driver.c`): AddPrinterDriverExW / A repointed here, Windows 2000's own at winspool.drv's ordinal-only aliases 1100 / 1101; with the flag, for the local spooler, XP's checks (levels 2/3/4/6, local driver and configuration files), the DRIVER_INFO's files staged as the caller into the printer driver directory (Windows 2000's spooler reads them only there), Windows 2000's own function without the flag, the directory left as it was; without the flag or for a remote spooler, Windows 2000's own. Imports kernel32 only (winspool and iphlpapi found at run time) |
| ExAds | activeds (ADSI) | 2 | **Windows XP's conversions between a binary security descriptor and ADSI's security-descriptor object** -- **BinarySDToSecurityDescriptor (#29)** and **SecurityDescriptorToBinarySD (#30)**, which Windows 2000's activeds.dll lacks; the augmented activeds forwards both, by name and at XP's ordinals (InfoPath imports #30 by ordinal to read a directory object's nTSecurityDescriptor). Windows XP's own code, ported from activeds 5.1.2600.5512 (Windows 2000's #27/#28 are not XP's: they keep the given ACE order, make every SD revision 1 and give a NULL DACL where XP gives an empty one): the trustee lookups in XP's order (the built-in group names read from the machine's own activeds, so in its language), the ACE builder, XP's canonical ACE order, the ACEs of an ACL named in one LsaLookupSids; on ADSI's own COM classes. `test/adssdtest.c`: 31 conversions identical to Windows XP SP3's own activeds |
| ExHid | hid | 3 | **Windows XP's HID report functions** -- **HidD_GetInputReport, HidD_SetOutputReport, HidD_GetMsGenreDescriptor**, which Windows 2000's hid.dll does not have; the augmented hid.dll forwards the three names. SDL (Steam's controller support: SDL2.dll, steamclient.dll, streaming_client.exe) looks up every HidD_ function it uses and gave HID up on Windows 2000 -- unloading hid.dll every few seconds. Windows XP's code (hid.dll 5.1.2600.5512): one synchronous request to the HID class driver on the caller's handle (IOCTL_HID_GET_INPUT_REPORT, IOCTL_HID_SET_OUTPUT_REPORT, IOCTL_HID_GET_MS_GENRE_DESCRIPTOR), 1 or 0 in EAX; Windows 2000's HID class driver answers ERROR_INVALID_FUNCTION, as Windows XP's answers for a device without such reports. `test/xplookupstest.c`: the same answer as the driver's own on Windows XP and on Windows 2000 |
| ExWbem | wbemprox (WMI's locator class, CLSID_WbemLocator: a COM server in system32\wbem) | 7 classes | **Windows XP's WMI connection flags** -- `IWbemLocator::ConnectServer` with **WBEM_FLAG_CONNECT_USE_MAX_WAIT**, which Windows 2000's locator refuses (WBEM_E_INVALID_PARAMETER) and Steam's client connects with to read the BIOS. Windows XP SP3's CLocator::ConnectServer around Windows 2000's own locator: the argument check, the single retry after RPC_S_CALL_FAILED, and for the flag the 60-second window after which the outstanding call is cancelled (CoEnableCallCancellation, CoGetCancelObject) -- the flag itself, as on XP, never passed on; the login, security and activation are Windows 2000's. Registered as the class's server with the server before kept and put back at uninstall. `test/wmiflagstest.c`: the same answers as Windows XP SP3's wbemprox.dll, and with the WMI service's process suspended the same RPC_E_CALL_CANCELED after 60 seconds. Three more classes of Windows XP's: its **proxy of a WMI namespace** (a program may call IWbemServices with ordinary strings, and ask with **LIKE**, which Windows 2000's service does not know: `SELECT * FROM Win32_Service WHERE Name LIKE 'W%'`; in the service, in front of the class of its event system, the same for permanent subscriptions); there also **EventNamespace** of `__EventFilter` -- a subscription in `root\subscription` whose events happen in another namespace, as every program since Windows XP makes them -- and the events' **TIME_CREATED**, who may get whose events (`__Event.SECURITY_DESCRIPTOR`, `__EventFilter.EventAccess`) and **who may listen** (`IWbemEventProviderSecurity`: the provider is asked, in the name of the one who wants to); **which providers WMI has loaded** (`Msft_Providers`, with Suspend, Resume, UnLoad and Load, `Msft_WmiProvider_Counters`, and the events of `MSFT_WmiSelfEvent`: a provider is loaded, a request goes to it, comes back or fails) and **who listens to what** (`MSFT_WmiEssEvent`: a listener begins, a filter is on, a consumer's provider is loaded); WMI's **objects as XML text** (CLSID_WbemObjectTextSrc) and the object factory; and a proxy in front of the event system's, which forgets a provider's process that has ended. And the two with which a **program registers a WMI provider of its own**, IWbemDecoupledRegistrar and IWbemDecoupledBasicEventProvider (A34) |
| ExWmiPrv | WMI (a program: the provider host, system32\wbem\ExWmiPrv.exe) | -- | **The process Windows XP's WMI providers run in** -- Windows 2000's WMI service loads providers into itself; Windows XP's need its own framedyn.dll and cimwin32.dll, whose names are taken there, and are used to a host. Each side gets what it expects of the other: the namespace with the identity of the program that asks, a sink of the host's own for the answers, IWbemEventSink with restricted sinks and IsActive, lists written by a handle, the printer commands of Windows XP's printui.dll. It asks the programs that have a provider of their own (the .NET Framework's, WCF's, any that uses Windows XP's registrar) for their objects and hands on their events, those of programs without COM through a pipe (`exwmiprv_pipes.c`); one that hangs or ends holds nobody up. Each of them is asked whether somebody may listen (`exwmiprv_admission.c`). The consumers of `root\subscription`, which Windows XP runs inside its service, find here what they know from there; an object that comes from another computer is looked through before WMI reads it. It also puts the class files into WMI's database at the first start and takes them out at the uninstall. DEFERRED_LOWLEVEL.md A34; `test/xpwmiclassestest*.c` |
| ExWmicookr | WMI (wmicookr.dll, a COM server in system32\wbem) | 1 class | **Windows XP's formatted performance classes** -- HiPerfCooker_v1, the provider of Win32_PerfFormattedData_*: a processor's load in percent, bytes a second, an average over the time between two samples; all 45 kinds of counters, in queries and in refreshers. Makes the classes out of Windows 2000's raw ones, in every language Windows has the counters' names in, whenever Windows 2000's own synchronizer has written those (ExWbem notices it) |
| ExNcobjapi | ncobjapi.dll (Windows 2000 does not have it) | 10 | **Windows XP's WMI events from programs that do not use COM** -- WmiEventSourceConnect, WmiCreateObjectWithFormat, WmiSetAndCommitObject and the other seven: a program names a class and its properties and sends an event as if with printf. Nothing of COM comes into the program: as on Windows XP, a thread of the library's gives the events to the provider host through a pipe, at once or collected, and before WMI runs they are kept. The program is called back when somebody begins or ceases to listen, and asked before whether he may (ESM_ACCESS_CHECK). Every kind of value, lists, objects in objects as Windows XP's; `test/xpwmiclassestest_nocom.c` runs on both systems, `test/xpwmiclassestest_pipe.c` has the programs that do not keep to the rules (DEFERRED_LOWLEVEL.md, A34) |
| ExVersion | kernel32 (version functions) | 5 | **The Windows version, answered by the module that asks** -- **GetVersion, GetVersionExA, GetVersionExW, VerifyVersionInfoA, VerifyVersionInfoW**, which the augmented kernel32 forwards here (the originals at its ordinal-only aliases 1132..1136). Office 2010's modules refuse Windows 2000 when they load -- MSO.DLL's DllMain wants at least Windows XP, SharePoint Workspace's shell extension GROOVEEX.DLL Windows XP SP3 -- also in programs that are not Office: Explorer loads GROOVEEX.DLL, and every program that sends mail through Simple MAPI loads Outlook's OLMAPI32.DLL and with it MSO.DLL (on Windows 2000 the delay-load exception 0xC06D007E ended that program). ExCompat's per-program version cannot reach them without lying to the whole program, so ExVersion decides per call: a module whose version resource gives the product the module entry `*` of ExCompat's AppCompat store names (`5.1.2600.3 product=14,49,6.0.5824`, written by `ExCompatCfg /preset office2010`, `/preset chrome49` and `/preset xpsep`: Office 2010's modules, Google Chrome 49's and the XPS Essentials Pack's -- a product named by the leading numbers of its product version, so `6.0.5824` is the pack's build alone and Internet Explorer 6's `6.0.2800` is not it) sees that version -- Windows XP SP3 -- in any program, while the program and its other modules keep Windows 2000's; a program ExCompat or ExSpoof gave another version keeps it in its own modules -- but **Windows' own modules**, those whose file lies in the system directory or the side-by-side store, are answered the running system's own version (read from the shared user data, ntdll.dll's file version and the kernel's CSDVersion, never from the PEB), as Windows XP's compatibility layers leave System32 and WinSxS modules out of their version lie (Internet Explorer 6's shlwapi.dll, told Windows XP, handed every file-association query to a class only Windows XP's shell32 has, and the file dialogs of such programs showed "My Documents" without a name -- DEFERRED_LOWLEVEL.md B39; the folders come from ntdll.dll's mapped-file name, no path written in; the program's executable stays its own, a module the module policy names keeps the policy's version, and Windows Installer's engine msi.dll sees what the program sees, because what it is told is what it tells the packages it installs -- B52), and so is the Direct3D runtime (a module whose export directory names it `d3d9.dll` or `d3d8.dll`), which drives the kernel by the version it is told, so in PowerPoint it still takes its Windows 2000 paths; everything else gets Windows 2000's own functions, unchanged. Where the answer is not Windows 2000's it follows **Windows XP SP3's own code**, ported from its kernel32 and ntdll: RtlVerifyVersionInfo's comparisons (the suite only when asked about, the conditions of an unmarked mask, the minor version as decimal text, the conditions a major version hands down), RtlGetVersion's suite rule for workstations, GetVersionEx's empty service-pack text. Held to Windows XP's ntdll (22,000+ requests) and, as the shipped binary, to Windows XP's and Windows 2000's kernel32 in one emulator by `test/host/exversion_hosttest.py`, and on the target by `test/versiontest.c` (with three probe DLLs: product 14, product 11, and one whose export directory names it d3d9.dll). Imports kernel32 only, and none of the five functions it serves: advapi32 and msvcrt import them, so it runs in winlogon and lsass |
| ExW2kSvc | lsass (LSA auth package) | 10 | **LSA authentication package for the XP service accounts** — a standalone DLL lsass loads at boot (not a Win32 shim over a host DLL), supplying the LocalService/NetworkService logon support W2K's own LSA lacks. The four AP entry points **LsaApInitializePackage / LsaApLogonUser / LsaApCallPackage / LsaApLogonTerminated**: `LsaApLogonUser` builds the `LSA_TOKEN_INFORMATION_V1` (user SID S-1-5-19/20, the well-known service logon LUID 0x3e5/0x3e4, the Everyone/BUILTIN\Users/SERVICE/Authenticated-Users/LOCAL/logon-SID group set and the XP privilege set) from fixed well-known SIDs and privilege LUIDs **only** — no LookupPrivilegeValue, so it never re-enters the LSA it runs inside and is identical on every language — establishes the logon session through the LSA dispatch table, and frees every allocation on every error path (validated alloc==free, the no-leak property that matters inside lsass). The dispatch-table layout and entry-point names were **RE-verified against the real W2K binaries** (msv1_0.dll uses AllocateLsaHeap at dispatch index [5]; lsasrv.dll resolves the classic `LsaApLogonUser` name), so the package is ABI-correct for live lsass, not just the documented contract. Caller-side helpers: **ExRegisterServiceAuthPackage** (idempotently registers the package under HKLM\…\Lsa\Authentication Packages), **ExUnregisterServiceAuthPackage** (its exact inverse, for the uninstall: every other package kept in its order, the value deleted when the package was all of it), **ExLogonServiceAccount** (drives LsaLogonUser through it), and **ExRunAsServiceAccount** (the LocalSystem-bridge primitive — obtains the token and launches a target under it with CreateProcessAsUserW, the user-mode way to run work as these accounts since the stock W2K SCM cannot; see DEFERRED_LOWLEVEL.md). All surface the genuine SeTcbPrivilege requirement, not faked. Imports only kernel32+advapi32, so it loads standalone inside lsass. |
| ExWinlogon | winlogon (a notification package, Winlogon\\Notify\\ExWrapper) | -- | **Windows XP's session-change events and power button** -- the source of SERVICE_CONTROL_SESSIONCHANGE and WM_WTSSESSION_CHANGE: Windows 2000's winlogon tells the package about every logon, logoff, lock and unlock, and it records each with its session for ExAdvapi and ExUser (ExCore's session record, `core/exsession.c`, `include/exsession.h`); it also records who logged on to the session and when they log off -- what Windows XP's winlogon tells its terminal server (WinStationNotifyLogon) -- in a volatile key, from which ExAdvapi answers WTSEnumerateSessions / WTSQuerySessionInformation; and **the power button shuts down as on XP**: a window procedure in front of winlogon's SAS window turns the power policy's shutdown request -- which Windows 2000's winlogon executed at once with NtSetSystemPowerState, no program told, unsaved work lost -- into the request Start > Shut Down makes (WM_LOGONNOTIFY LOGON_LOGOFF, EWX_SHUTDOWN \| EWX_POWEROFF), so every program is asked and the user can cancel (`exwinlogon_power.c`, `test/powerbuttontest.c`); and **the logon waits only for what Windows XP waits for** (`exwinlogon_startup.c`, called by ExCompat before winlogon's own code runs): not for the network on a machine outside a domain (unless WaitForNetwork asks for it), not 3 seconds for the sound library's registration with Plug and Play and not for the sound card's drivers (`exwinlogon_sound.c`: Windows XP's queue for the sounds of windows), not 2 minutes in Safe Mode for a service that is not started there -- a machine that logs on by itself goes from winlogon's start to the user's programs in 1 second instead of 9.7 (DEFERRED_LOWLEVEL.md, "The logon waits only for what it needs"); and **the desktop does not wait for the services**: the installer starts Windows 2000's registry of event trace providers (the service Wmi) with the system, where Windows XP has it in the kernel, so that Office 2010's shell extension no longer holds Explorer up until the last automatic service runs (same section) |
| ExConsrv | the console server in csrss (winsrv's ConServerDllInitialization, through the augmented ntdll) | -- | **Windows XP's AttachConsole, in the console server**: Windows 2000's console server could attach a process to a console only when it was created; ExConsrv, loaded into csrss by the augmented ntdll's routine ExConServerDllInitialization (winsrv's export forwards there; when ExConsrv.dll cannot be loaded the routine runs winsrv's own initialisation, so csrss always starts), adds XP's request number 0x252 to name the console a thread will join and answers that thread's AllocConsole request by attaching it as XP's SrvAttachConsole does -- the target locked and opened as the caller, CSR_PROCESS_CONSOLEAPP, the target's console data copied and the console server's own AddProcessRoutine and ConnectRoutine (handles inherited, the Ctrl and properties routines recorded, the console's events duplicated), XP's standard handles 3, 7 and 11 and XP's status for every refusal; ExKernel's AttachConsole names the target and lets Windows 2000's AllocConsole do the client's set-up (`modules/exconsrv/exconsrv.c`, `include/exconsole.h`, `test/attachconsoletest.c`) |

How many functions ExWrapper gives programs, and their names, are counted from
what the installer package ships by `tools/function_inventory.py` -- see README.md,
"How many functions, and which", and FUNCTIONS.md (every module export with how
programs reach it). The original **442 Win32 additions
across 12 host-DLL shims** (kernel32, ntdll, comctl32, shell32, setupapi, shlwapi,
msvcrt, advapi32, gdi32, ws2_32, user32, ole32) are each validated identically on
W2K-shim and XP-native by the comparative harness. Added for the Office 2010 effort:
the **10-export ExW2kSvc** LSA authentication package, and **fourteen more host-DLL shims**
— ExUxTheme (53), ExBcrypt (14), ExRpcrt4 (10), ExMsi (2), ExDnsapi (6), ExOleaut (79), ExCrypt (5),
ExUrlmon (5), ExNls (51, kernel32's locale functions with Windows XP's invariant locale, and Windows Vista's
locale names, named-locale functions and preferred UI languages),
ExDbghelp (2, dbghelp's minidump writer and reader, held to XP's own dbghelp byte for byte),
ExSpool (2, winspool's DEVMODE check, held to XP's own winspool.drv in an emulator),
ExVersion (5, kernel32's version functions answered by the asking module, held to XP's and
Windows 2000's own kernel32 in an emulator), ExAds (2, activeds' security-descriptor
conversions, held to XP's own activeds on the target), ExHid (3, hid.dll's report
functions, Windows XP's requests to the HID class driver) —
validated by their XP-era target binaries loading and running on W2K (and, for ExBcrypt,
against published crypto test vectors). ExOleaut (oleaut32 ordinal 327,
SetOaNoCache) is what lets the XP-era Mypal 78 browser's xul.dll bind on Windows
2000 — see "Running Mypal 78" below — and its VT_I8/VT_UI8 support (held to XP's own
oleaut32 by a comparative test) is what SharePoint Workspace needs to start; ExCrypt (held to XP's crypt32 by an emulated comparison) is what it needs to create its account. Alongside them are the standalone executables/residents
ExSvcHost.exe, ExSvcAcctd.exe, ExSpoof.exe and ExCompat.dll (see the SPP section above).

Alongside the DLLs the build also produces **`ExSvcHost.exe`**, a small standalone LocalSystem bridge service: the W2K Service Control Manager starts it like any LocalSystem service (which it fully supports), and it launches the configured programs **under LocalService / NetworkService** through the ExW2kSvc package — the supported way to run work as those accounts without patching `services.exe` (which the W2K SCM cannot do itself; see DEFERRED_LOWLEVEL.md). `ExSvcHost.exe /install` registers it and the LSA package; `/uninstall` removes it and takes the LSA package back out of lsass's list. Its logic lives in ExAdvapi's service-account host functions (above) and is validated there; the EXE is the thin SCM shell. As the one ExWrapper component that runs for the life of the system it also keeps two things Windows XP's kernel does and Windows 2000's lacks: the low/high memory-condition events (`exsvchost_memcond.c`) and, for jobs whose limits include JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE, ending every process of the job when its last handle is closed (`exsvchost_jobclose.c`: ExKernel asks it over a named pipe; it holds its own handle to each such job and ends the job when that handle is the only one left -- at once when the process that asked ends, otherwise within 200 ms; `include/exjobclose.h`); and Windows XP's **Network Location Awareness service** (`exsvchost_nla.c`, XP's NLA service rebuilt: the public and private LPC ports \NLAPublicPort / \NLAPrivatePort with XP's messages, the networks data in shared sections, the slow checks -- ad hoc, managed, Internet reachable -- for LUP_DEEP, the change notifications completed by event, APC, completion port or window message, the friendly names of all users and of each user watched, address changes from Windows 2000's NotifyAddrChange; `include/exnla.h`). It watches the WMI provider host, too: when an error of a provider has ended it, those who listen to its providers' events go on getting them, as on Windows XP (`exsvchost_wmihost.c`, DEFERRED_LOWLEVEL.md A34). And it gives an event trace session with several files (EVENT_TRACE_FILE_MODE_NEWFILE) its next one when one is full, which Windows XP's kernel does (`exsvchost_tracefiles.c`, DEFERRED_LOWLEVEL.md B5). In the first start after Setup it also registers Windows Installer 4.5 (`exsvchost_installer.c`: `msiexec /regserver` deletes and creates the service MSIServer, and Windows creates a service only once every automatic service has been started -- so it waits for that, beside the desktop instead of in front of it, and does it again in the next start should Windows be shut down in between). And one minute after each start it looks whether system32 still has the DLLs ExWrapper has extended; when Windows has put others there -- an update, another type of computer --, it has them extended as well and asks for a restart (`exsvchost_systemdlls.c`, DEFERRED_LOWLEVEL.md B18).
Shared runtime services (locale-correct ANSI⇄Unicode conversion, the NT-routine
resolver, and the **printf format engine** `ExCoreFormatA/W` behind the msvcrt and
ntdll printf variants) live in `ExCore.dll`. The LZ family is implemented as true
PE forwarders to Windows 2000's own `lz32.dll` (the real decompressor already present
on the system) rather than reimplemented.

The remaining functions are tracked in `DEFERRED_LOWLEVEL.md` (the ones that
need a low-level foundation) and are otherwise being implemented easiest-first.

Each module imports its shared plumbing from `ExCore.dll`, so locale handling and
native-call conventions are written and tested exactly once. Every module is given a
distinct preferred image base so that none has to be relocated at load time.

## Running Office 2010 on Windows 2000 — the Software Protection Platform stack

> **For the step-by-step install procedure, see [`OFFICE_INSTALL.md`](OFFICE_INSTALL.md)** — the
> complete ordered runbook (Rollup 1 → shims, which bring MSXML 6.0 → osppsvc bring-up → the two-part
> ExSpoof/ExCompat launch), including the gotchas (drive-letter auto-detect, `ose.exe` needs its
> own spoof entry, `reg.exe` is absent on base W2K). This section explains the *mechanisms*.

A major goal of the suite is installing **Microsoft Office 2010 Professional Plus**
on Windows 2000. Office 2010's setup and its licensing service (the *Software
Protection Platform*, SPP) import a number of Windows XP / Server 2003 era entry
points that Windows 2000 does not provide, so the stock binaries fail to load or
run. Rather than patch any Office or system binary (a hard project rule — nothing on
disk is modified), each gap is filled by a shim module whose name the loader resolves,
or by a resident that corrects process state at runtime.

### Modules that make the Office 2010 / SPP binaries load and run

| Module | Base / form | Unblocks | What it provides |
|---|---|---|---|
| **ExRpcrt4** (ExRpcrt4.dll) | 0x5C440000, rpcrt4 forwarders | `osppsvc.exe`, `osppc.dll`, `osppobjs.dll`, **Windows Installer 4.5 (`MSIServer`)** | The three XP rpcrt4 additions they import by name — `I_RpcExceptionFilter`, `I_RpcBindingInqLocalClientPID`, `RpcServerInqCallAttributesW` — plus `RpcServerRegisterIfEx` / `RpcBindingSetAuthInfoExW` hooks that let the SPP RPC server come up correctly as a service (the security-callback and endpoint path). `I_RpcBindingInqLocalClientPID` is a **genuine three-tier read**, service-level- and locale-independent: (1) it reads the local client's pid from the W2K LRPC server-call object at a known offset — **+0x8C on SP4, +0x94 on SP4 Update Rollup 1** (Rollup 1 grows the object header by 8 bytes), the analogue of XP's binding+0xB0 — validated by the object's 0x89ABCDEF signature and 0x2000 type tag and confirmed live; (2) failing a known offset, it locates this process's own pid in the object and reads the client field a fixed 0x34 before it, so any service level is covered without a blind scan; (3) for Installer 4.5's **out-of-process custom-action server** — whose validation query runs on a thread that carries no client pid in its current call object — it returns the pid of the **youngest** `msiexec.exe` child this installer spawned (the one now connecting), chosen by **creation time** from a single `NtQuerySystemInformation(SystemProcessInformation)` snapshot. Creation time, not pid: Windows recycles pids and does not hand them out in creation order, so the newly-spawned *Elevated* CA server for a deferred action routinely gets a *lower* pid than an older pooled *Impersonated* server still alive — a highest-pid pick returns the stale pooled server and the installer rejects it as "Unknown Process" → 1719 (observed: deferred `CA_BeginHelpTransaction`'s server pid 996 created after the pooled pid 1008). The snapshot opens no process, so it works from the thread impersonating the install client (whose token cannot `OpenProcess(PROCESS_QUERY_INFORMATION)` the SYSTEM-owned CA server to read its creation time); a ToolHelp highest-pid walk is kept only as a fallback. Tier (1)/(2) let server-side **begin-transaction** succeed (its transaction-manager constructor needs the client pid and turns any failure into 1603); tier (3) stops the installer rejecting its own CA server as an "Unknown Process" (1719). Together they make a quiet per-machine MSI 4.5 install — handoff → begin-transaction → out-of-process custom actions → InstallFinalize — return **0** on the clean SP4+Rollup1 image. Everything the W2K RPC runtime already has is reached through its own exports. |
| **ExMsi** (ExMsi.dll) | 0x5C400000, msi.dll ord. 264 | `osetup.dll` (Office setup engine) | `MsiSourceListEnumSourcesW` — a Windows Installer 3.0 addition `osetup.dll` imports by ordinal 264, so on W2K's Installer 2.0 it would fail to bind (“a required OSETUP.DLL cannot be loaded”). Returns the correct *ERROR_UNKNOWN_PRODUCT* for a not-yet-registered product. Also `MsiMessageBoxExW`. Its larger part, Windows Installer following the program, is in the table above. |
| **ExDnsapi** (ExDnsapi.dll) | 0x5C480000, dnsapi forwarder | `osppobjs.dll` | `DnsFree` — XP's `DNS_FREE_TYPE`-dispatching free (W2K shipped only `DnsRecordListFree`). osppobjs resolves KMS SRV records and frees them with `DnsFree`. No DNS logic reimplemented; it dispatches to the genuine W2K free paths. Since 2027-01-02 also what Windows XP's dnsapi tells of the DNS client's configuration (`exdnsapi_configinfo.c`: `DnsQueryConfigAllocEx`, `DnsFreeConfigStructure`, `DnsQueryConfig`; `test/dnsconfigtest.c`; DEFERRED_LOWLEVEL.md B70). |
| **ExBcrypt** (Bcrypt.dll) | 0x5C4C0000, CNG | the SPP crypto surface | A real **Bcrypt.dll for Windows 2000** — which has no CNG at all. Genuine, test-vector-verified SHA-256/384/512, SHA-1, MD5, HMAC-over-any, `BCryptGenRandom`, and RSA PKCS#1 v1.5 `BCryptVerifySignature` + `CryptImportPublicKeyInfoEx2`-equivalent. (Implemented from first principles — W2K has no SHA-2 anywhere to delegate to.) |
| **ExUxTheme** (uxtheme.dll) | 0x5C3C0000, 53 exports (48 named + 5 by ordinal) | Office 2010 `setup.exe`, MPC-HC (ordinal 61), pywin32's `_winxptheme`, any XP program that draws themed controls | **Windows XP SP3's uxtheme as it runs with the Windows Classic style** — Windows 2000's look stays the default: no visual style is ever loaded, so every window keeps Windows 2000's classic appearance. XP's export table (the 48 named exports at XP's ordinals, OpenThemeDataEx at ordinal-only #61, the Classic* system functions #43–#46; XP's aliases GetThemeColor = GetThemeEnumValue = GetThemeInt and GetThemeFilename = GetThemeString kept), and XP's own code on that path, ported from its uxtheme.dll: each function's argument checks before the handle check (E_INVALIDARG / E_POINTER / E_HANDLE in XP's order), the window properties SetWindowTheme and EnableThemeDialogTexture keep at XP's fixed atoms (0xA910–0xA917) and their WM_THEMECHANGED, DrawThemeParentBackground's WM_ERASEBKGND / WM_PRINTCLIENT handshake with the parent and its clip region, the system values through a NULL theme (classic colors, brushes, sizes, fonts), EnableTheming's ThemeManager settings and visual-style policy in the user's own hive, GetThemeDocumentationProperty reading a visual-style file's documentation section with XP's parser. Three answers differ from XP's for Windows 2000's own reasons (DrawThemeIcon needs Common Controls 6.0; Windows 2000's user32 has no flat-menu setting; no themeui to reapply a style), documented in DEFERRED_LOWLEVEL.md. Held to XP's uxtheme.dll in one emulator by `test/host/exuxtheme_hosttest.py` (26,370 checks) and on the target by `test/uxthemetest.c` (69 checks, the same on Windows XP SP3 with its Themes service stopped). |
| **ExCompat** (ExCompat.dll, resident) | registry-driven | setup.exe + installed Office apps | Raises the OS version *only the named programs* see (to e.g. Windows XP SP3) via `GetVersion`/`GetVersionEx`/`VerifyVersionInfo`, per-application by name from a saved registry entry — the *fcwin2k* model — while the real W2K keeps reporting 5.0 to winlogon, the SCM and everything else. It also applies **Windows XP's compatibility layers and their inheritance through `__COMPAT_LAYER`** by Windows XP's own rules (the Layers store by long path, the inherited variable written back by a layered process, system programs left out and the variable dropped there except by `cmd.exe`; `include/exlayers.h`, DEFERRED_LOWLEVEL.md B45). |
| **ExSpoof** (ExSpoof.exe) | per-process | one-shot launches | Launches an XP-era target on Windows 2000 by doing two things its own process needs, both in memory only: (1) it **relaxes its own subsystem-version loader gate** (`kernel32!BasepIsImageVersionOk`) so `CreateProcess` will accept a PE whose subsystem version is > 5.0 — e.g. Office 2010 `setup.exe` (subsystem 5.1), which a plain launcher cannot start (`CreateProcess` fails `ERROR_BAD_EXE_FORMAT` / 193); and (2) it writes the chosen newer version into the **target's PEB** before the target executes a single instruction, so the target sees (say) XP SP3 from its very first version check. Touches nothing system-wide — no registry value, no patched on-disk DLL; when it exits there is nothing to undo. The spoof reaches the target's **children** as Windows XP hands a compatibility choice down: ExSpoof sets `__COMPAT_LAYER` in the environment the target inherits to the layer naming exactly the chosen version (`WINXPSP3`), and `ExCompat` applies it in each child by Windows XP's rules (DEFERRED_LOWLEVEL.md B45). With `/newer` it takes the oldest Windows that is enough for the program or package itself (`exspoof_choice.c`), see *Run as newer NT* below. |

### Run as newer NT -- the Windows a program needs, found by itself

The entry "Run as newer NT" in the menu of `.exe`, `.msi` and `.msp` files (made by Setup, in the language of the running Windows) is
`ExSpoofGui.exe /newer "%1" %*`. Five parts work together (DEFERRED_LOWLEVEL.md B54):

| Part | What it does |
|---|---|
| ExSpoof `/newer` (`modules/exspoof`) | takes the oldest Windows that is enough: the header, the imports held against a table of what Windows Vista and later brought, the libraries beside the program; a package's launch conditions. Tells who started it what became of the program (`/report`, `exspoof_report.h`) |
| ExSpoofGui `/newer` (`modules/exspoofgui`) | starts ExSpoof, watches the program's processes and message boxes, understands a refusal in any language, asks whether to start again with the next Windows, remembers the answer for that file |
| ExCompat | gives what the program starts at least the run's Windows, and a newer one to a program made for that (the word `NEWERNT` in `__COMPAT_LAYER`); a program ExSpoof has given its version keeps it whatever is remembered for its name (`include/exgiven.h`) |
| ExMsi | tells each package of the run the Windows it takes, when it refuses the run's |
| Setup | makes and removes the entries |

### Using the ExCompat per-application version spoof (`ExCompatCfg.exe`, on-image name `EXCCFG.EXE`)

`ExCompat.dll` is a resident shim that makes **only the programs you name** see a newer
Windows version (default Windows XP SP3), while the real Windows 2000 keeps reporting 5.0 to
winlogon, the SCM and every other process. This is the *fcwin2k* model: per-application,
fully revertible, never a system-wide version change and never a patched binary. Office 2010
`setup.exe` (and `ose.exe`, the Office apps, `osppsvc.exe`) refuse to run on a
5.0 OS; ExCompat is what lets them believe they are on XP without lying to the rest of W2K.

**How it works.** `ExCompatCfg.exe` writes entries under `HKLM\SOFTWARE\ExWrapper` (and the
loader hook); `ExCompat.dll` — loaded into every `user32`-linked process via `AppInit_DLLs`
— reads them at process start:
- `…\ExWrapper\AppCompat`   — value *name* = image file name (e.g. `setup.exe`), *data* = the
  version string (`major.minor.build.servicepack`) that image should see. For a listed image,
  `GetVersion` / `GetVersionEx` / `VerifyVersionInfo` return that version; nothing else changes.
  The value named `*` is the **module entry**, read by ExVersion.dll (the augmented kernel32's
  version functions), not by ExCompat: `* = 5.1.2600.3 product=14,49,6.0.5824` gives every
  *module* whose product version is 14.x -- Office 2010's --, 49.x -- Google Chrome 49's -- or
  6.0.5824.x -- the XPS Essentials Pack's, which the .NET Framework 3.0 installs -- Windows XP SP3
  in any program that loads it (Explorer with SharePoint Workspace's shell extension, a program
  sending mail through Simple MAPI, the spooler and every program printing to the XPS Document
  Writer), while that program and its other modules keep seeing Windows 2000. It must name its
  products; a product is the leading numbers of a product version -- one (`14`: every 14.x), two
  or three (`6.0.5824`: that build alone, where `6` would also be Internet Explorer 6's and
  MSXML 6's).
- `…\ExWrapper\LoaderRelax` — images allowed to LAUNCH an XP-era child (PE subsystem version
  > 5.0) without being spoofed themselves (e.g. the `cmd.exe` running the install batch), by
  relaxing kernel32's subsystem-version gate in that process's memory only.
- `…\Windows NT\CurrentVersion\Windows\AppInit_DLLs` — loads the resident at process start.

**Commands** (run as administrator; the resident must be `/enable`d for entries to take effect):

| Command | Effect |
|---|---|
| `EXCCFG /status` | show whether the resident is registered, and list every saved entry |
| `EXCCFG /set <image.exe> [ver]` | spoof `<image.exe>` to `ver` (default `xpsp3`) |
| `EXCCFG /set <image.exe> [ver] /product P` | the same, only for an image of product version `P` (`14` = every 14.x, `6.0.5824` = that build) |
| `EXCCFG /set * <ver> /product P` | the module entry: every module of product `P` sees `ver`, in any program |
| `EXCCFG /preset office2010` | XP SP3 for the 36 Office 2010 programs and the module entry, all restricted to product 14 |
| `EXCCFG /preset chrome49` | product 49 -- Google Chrome 49's modules -- in the module entry (XP SP3) |
| `EXCCFG /preset xpsep` | product 6.0.5824 -- the XPS Essentials Pack's modules, the XPS Document Writer's driver among them -- in the module entry (XP SP3) |
| `EXCCFG /preset adobecs4` | XP SP3 for the Creative Suite 4 programs built on Adobe's OWL library, each restricted to its own CS4 product version (Photoshop.exe 11, Bridge.exe 3, AfterFX.exe 9, Adobe Media Encoder.exe 4, ...) |
| `EXCCFG /preset umdf` | Microsoft's driver frameworks: products 6.1.7600, 6.0.6001 and 6.0.6000 in the module entry, XP SP3 for WUDFHost.exe, for `svchost.exe -k WudfServiceGroup` and for the frameworks' own update.exe |
| `EXCCFG /preset wmp10` | product 10.0.0 -- Windows Media Player 10's modules -- in the module entry (XP SP3) |
| `EXCCFG /unpreset <preset>` | take a preset's entries out again (the installer runs the six presets above) |
| `EXCCFG /del <image.exe>` | remove one spoof entry |
| `EXCCFG /clear` | remove all spoof entries |
| `EXCCFG /relax <image.exe>` | let `<image.exe>` launch XP-era (subsystem>5.0) children unspoofed |
| `EXCCFG /unrelax <image.exe>` | remove one loader-relax entry |
| `EXCCFG /enable` | register the resident (`AppInit_DLLs`) — entries only take effect after this |
| `EXCCFG /disable` | unregister the resident (restore the clean default) |
| `EXCCFG /baseline` | clean slate before an install: `/disable` + `/clear` + clear loader-relax |

`ver` is a friendly name — `xp`/`xpsp3` (= `5.1.2600.3`, the default), `xpsp2`, `xpsp1`,
`xprtm`, `2003`, `vista`, `2000` — or an explicit dotted version such as `5.1.2600.3`.

**Caveats (important).**
- `/enable` affects only processes started **afterwards** — AppInit_DLLs is read at process
  creation. Always set the entries, then `/enable`, then launch the target.
- A spoofed image must link `user32` for the resident to load into it (setup.exe, msiexec,
  ose.exe and the Office apps all do; a pure console tool that does not link user32 won't be
  spoofed).
- Entries persist in the registry across reboots until `/del`, `/clear` or `/baseline`.
- **Choose the setup program, and nothing else.** Its packages follow it: Windows Installer, whose service does
  the installing, tells each package the Windows its program sees, and so do the programs an installation starts.
  A `.msi` that is opened by itself and only accepts Windows XP gets Windows XP without being asked. An entry for
  `msiexec.exe` is not needed any more (setup takes back the one it used to make); with one, every package of every
  program is told that version. A product keeps the Windows it was installed for when it is repaired, changed or
  removed (`DEFERRED_LOWLEVEL.md` B53).
- `EXCOMPAT.LOG` is written to the system drive's root for post-mortem of a batch run. All
  registry paths are resolved by the API (no hardcoded `C:\WINNT`); the spoof works on any
  localized W2K whatever the system drive or Windows-directory name.

**Canonical Office 2010 install sequence** (the install batch runs this before `setup.exe`):
```
EXCCFG /baseline
EXCCFG /set setup.exe   xpsp3
EXCCFG /set setupe.exe  xpsp3
EXCCFG /set ose.exe     xpsp3
EXCCFG /set osppsvc.exe xpsp3
EXCCFG /relax setup.exe
EXCCFG /relax setupe.exe
EXCCFG /relax ose.exe
EXCCFG /relax osppsvc.exe
EXCCFG /enable
    ...then launch setup THROUGH ExSpoof (never directly):
    ExSpoof <SRC>\setup.exe /config C:\OIC.XML
```
One LoaderRelax entry is **not** in this list because it is not set by the install batch: the
**service controller itself**, `services.exe`. The ExWrapper *installer* opts it into LoaderRelax
permanently (and it takes effect on the installer's reboot), so the W2K SCM can launch
XP-subsystem services. Without it, Office's `osppsvc.exe` (subsystem 5.1) is rejected by the SCM's
own loader gate the instant it is started and setup fails with **Windows Installer error 1920**
("osppsvc failed to start") — confirmed by reading `services.exe`'s un-relaxed
`BasepIsImageVersionOk` out of a live RAM dump. (See DEFERRED_LOWLEVEL.md § "service launch — 1920".)

After the install, keep the per-application entries (e.g. `osppsvc.exe`, `EXCEL.EXE`) and
leave the resident enabled, so any installed Office binary that version-checks its own files
at runtime still sees XP. Use `EXCCFG /baseline` only when you want to start a fresh install
from a known-clean state.

### `ExSpoofGui.exe` — the friendly, classic-Windows front-end

For users who would rather not use the command line, `ExSpoofGui.exe` is a plain Win32 dialog
(the classic Windows 2000 look) that drives `ExSpoof.exe` and `ExCompatCfg.exe` for you. It is
built by `build/build-gui.sh` (freestanding, no CRT, pinned to OS version 5.00) and ships
next to the two tools; it re-implements none of their logic — every action just runs the
matching tool — and both it and `ExCompatCfg` take the friendly-name ↔ version-number table
from the one shared header `include/exverpresets.h`, so they can never disagree.

What makes it *intelligent*: pick a program or package (Browse…, or pass it on the command line / drop it
on the exe) and it shows which Windows that needs and why. The list "Pretend to be" stands on **The Windows it
needs** -- *Run as newer NT*, above --; a certain one can be chosen instead. Then one **Go** button either:
- **runs it now** — once, through `ExSpoof`, or
- **remembers it** — `ExCompatCfg /set` (+ `/relax`), honouring the resident on/off checkbox,

by a radio choice. A **Remembered programs** list shows every saved entry with its version and
the resident's state, with **Remove**/**Refresh**. It finds the two tools next to its own exe
(no hardcoded paths) and reads the saved list straight from `HKLM` for display.

Its whole UI is **localized into 15 languages** (English, French, German, Spanish, Italian,
Portuguese, Dutch, Russian, Polish, Turkish, Japanese, Korean, Simplified and Traditional
Chinese, and Arabic) from the shared `include/exlang.h`, selected automatically from the running
Windows' UI language (`GetUserDefaultUILanguage`, Chinese split by sub-language, English
fallback), so it presents itself in the user's own language on every localized Windows 2000.

### Launching Office 2010 `setup.exe` — the two-part spoof (`ExSpoof` **and** `ExCompat`)

`setup.exe` is a **subsystem-5.1 (Windows XP) GUI image**, so two different Windows 2000
mechanisms must cooperate to run it, in this order. **This is the piece that is easy to forget
— do not launch `setup.exe` directly.**

1. **Getting it born — `ExSpoof`.** A child can only be `CreateProcess`'d if the *launcher's*
   `kernel32!BasepIsImageVersionOk` accepts the child's PE subsystem version. On stock W2K that
   gate rejects anything newer than 5.0, so a plain `setup.exe` run from the install batch's
   `cmd.exe` fails immediately with **`ERROR_BAD_EXE_FORMAT` (193)** and setup never starts —
   and because it never starts, `AppInit_DLLs`/`ExCompat` never get the chance to touch it.
   `ExSpoof` is built for exactly this: in its own process it (a) relaxes that gate in memory
   (copy-on-write page; the on-disk `kernel32.dll` is never modified) so `CreateProcess` will
   accept the 5.1 image, and (b) writes XP SP3 into the child's **PEB** before the child runs a
   single instruction, so setup sees XP from its very first version check. Always launch the
   installer through it:

   ```
   ExSpoof <SRC>\setup.exe /config C:\OIC.XML
   ```

   `ExSpoof` needs **no** `LoaderRelax` entry of its own — it relaxes its own gate itself.

2. **Carrying the spoof down the process tree — `ExCompat`.** Once `setup.exe` is running it
   maps `user32`, `AppInit_DLLs` loads `ExCompat`, and ExCompat (idempotently) re-applies the
   XP version, relaxes *setup's own* loader gate so setup can in turn launch its 5.1 children,
   gives `VerifyVersionInfo` Windows XP's rules (ExVersion's, where the augmented kernel32
   forwards the function to it; otherwise through an in-memory redirect of kernel32's own),
   and installs the `CreateProcessW` propagation hook that injects
   ExCompat into the 5.1 children setup spawns (such as `ose.exe`, which `AppInit_DLLs` alone
   cannot reach because it has no `user32` import). This is why the `EXCCFG /set` + `/relax` +
   `/enable` block above is still required alongside ExSpoof.

In short: **`ExSpoof` launches and spoofs `setup.exe`; `ExCompat` spoofs everything `setup.exe`
spawns.** Neither alone is enough — ExSpoof does not propagate into children, and ExCompat
cannot act on a process the loader gate refused to create in the first place. Verified on this
image: with the gate-relaxing ExSpoof, `setup.exe` loads ExCompat and reports
`attach: opted in (spoof+relax)`, `gate: patched`, `cpw-hook: armed` — i.e. it is born, spoofed
to XP SP3, and set up to carry the spoof onward.

### Running osppsvc as the real NETWORK SERVICE (S-1-5-20)

Office 2010 registers its SPP service `osppsvc` as `NT AUTHORITY\NetworkService`.
The stock Windows 2000 Service Control Manager has no LocalService/NetworkService
support, so this normally cannot start at all. The suite makes it genuinely run as
**the real S-1-5-20** (not a fake or LocalSystem substitute):

* **ExW2kSvc** (the LSA authentication package, above) mints a true LocalService/
  NetworkService token and logon session inside lsass.
* **ExSvcAcctd.exe** prepares the accounts (the XP ProfileList footprint +
  `SeServiceLogonRight`) and **watches the service database**, rewriting any
  account-service `ObjectName` from `NT AUTHORITY\NetworkService` (which makes the
  W2K SCM inject an unstartable implicit Net Logon dependency) into the `.\NetworkService`
  local form the SCM starts directly — converting it before the installer’s start call.
* **ExSvcHost.exe** is a LocalSystem bridge service for launching arbitrary programs
  under these accounts where a full SCM-managed service is not required. At every boot
  it also establishes the accounts -- the same preparation and watcher as ExSvcAcctd,
  the accounts' hives mounted, and their profiles made and loaded as Windows XP's
  userenv makes them: the profile folder and the hive owned by the account, Default
  User's system folders, the per-user classes hive with `Software\Classes` linked to it
  (DEFERRED_LOWLEVEL.md B30).

With this stack, `osppsvc` starts as S-1-5-20 and the full SPP RPC chain
(`SLOpen` → key/license operations) works. The deep reverse-engineering evidence for
each step is in `DEFERRED_LOWLEVEL.md` (§ *XP service accounts* and § *Office 2010 SPP*).

### One-shot base installer (`spp-base-install.sh`) and verified service accounts

`vm/spp-base-install.sh` establishes the whole base on the test image in one run, so every
later test boots into a known-good state instead of re-running a fragile per-test bring-up:

1. rebuilds the shims **production** (no diagnostic trace/pause) and deploys the full ExWrapper
   system layer — the augmented system DLLs **and all 18 `Ex*.dll` modules** — into `system32`;
2. deploys the service-account/osppsvc setup tools into `C:\`;
3. installs the canonical per-boot bring-up **`C:\SPPUP.BAT`** and runs the one-time base setup;
4. **verifies** end-to-end and reports to the serial log.

What persists across reboot: the shims, `SeServiceLogonRight` for S-1-5-19/20, the `ProfileList`
footprint, and the `osppsvc` service registered with `StartName=.\NetworkService`. A few pieces
are inherently **per-boot** (the loader-gate relax, the ObjectName watcher, the account/hive
registration), so a bare `net start osppsvc` on a cold boot is not enough by itself; the
canonical **`C:\SPPUP.BAT`** re-establishes them (watcher + `SPPBASE.EXE` + relax + re-create +
start) in one deterministic, idempotent step. Any test simply does `call C:\SPPUP.BAT` first.

Verified on a clean boot (nothing but `call C:\SPPUP.BAT`): `svctok` reports `osppsvc`'s live
process token is **`S-1-5-20` → NetworkService CONFIRMED**, and `svcprobe` logs a service on
end-to-end under both `.\NetworkService` (S-1-5-20) and `.\LocalService` (S-1-5-19). (Only one
service per built-in account can hold its logon session concurrently — a known limitation, not a
blocker for Office, which needs just `osppsvc` as NetworkService.)

### Current status

The live, dated status is kept in **`README.md`** (the Office 2010 section) and
**`HANDOFF/STATUS.md`**; this section is only a summary.

- **Service accounts — done and verified.** `osppsvc` runs as the real S-1-5-20, both
  built-in accounts start services, and the state persists across reboot.
- **Error 1920 (osppsvc would not start) — fixed:** the installer opts `services.exe` into
  `LoaderRelax`, so the SCM can launch XP-subsystem services.
- **Error 25004 (product key rejected) — fixed (2026-12-07):** osppsvc's license engine
  needs the CryptoAPI *PROV_RSA_AES* provider (type 24), which Windows 2000 lacks.
  ExAdvapi now provides it (`exadvapi_aesprov.c` on `core/crypto`), system-wide since
  2026-12-08 (the augmented advapi32 forwards its CryptoAPI exports to ExAdvapi's dispatcher;
  every Office application needs the provider too, with HMAC, for its own license check). (The earlier version-spoof and config-load hypotheses were investigated and
  refuted; the record is in `diagnostics/FINDINGS_25004.md`.)
- **InstallOSppMof (Windows Installer 1603) — fixed:** ExCompat renders the Windows 2000
  form of `OSPPWMI.MOF` (without the XP-only `__Win32Provider.HostingModel`) on the fly
  inside `mofcomp.exe`.
- **Result:** Office 2010 Professional Plus installs completely on Windows 2000 SP4 +
  Update Rollup 1 through the installer (setup exit code 0, proof of purchase installed).
- **Still open:** surfacing *every* `Ex*` export under its home system DLL's name (today the
  augmented system DLLs forward the curated set XP-era software needs; extending
  `augment_system_dlls.sh` with `tools/extend_pe_exports.py` would make all of them
  resolvable by name for any program), WMI autorecover coverage for the MOF rendering, and
  the non-blocking SCM event 7005 at osppsvc start.

## Running Mypal 78 on Windows 2000 — the XP-era browser

[Mypal 78](https://www.palemoon.org/mypal/) is a Firefox-78-ESR-derived browser built for
Windows XP. Like Office 2010 it is an XP-era binary set: its executables carry a subsystem
version above 5.0 and its `xul.dll` imports a few post-2000 APIs. Getting it to run on
Windows 2000 reuses the whole ExWrapper machinery already built for Office, plus **one new
one-function shim**.

### The two mechanisms Mypal needs

1. **OS-version spoofing — reused unchanged.** `mypal.exe` and `plugin-container.exe` are
   launched through `ExSpoof.exe` and configured in `ExCompat` (the on-image `EXCCFG.EXE`
   `/set … xpsp3`, `/relax`, `/enable` sequence) exactly as Office's `setup.exe` is. This
   relaxes the Windows 2000 loader's subsystem-version gate (`BasepIsImageVersionOk`) in
   memory (copy-on-write, never on disk) and presents XP SP3 in the PEB, so the binaries
   load and their `GetVersion*` checks pass. See the two-part spoof section above — the Mypal
   launch is the same path.

2. **The one genuine API gap — oleaut32 ordinal 327 (`SetOaNoCache`).** A complete
   static import-closure sweep of the Mypal binary set (`tools`-side `sweep_imports.py`,
   resolving every static import of every shipped PE by **name and by ordinal** against the
   augmented system DLLs, the stock W2K DLLs, and Mypal's own bundled DLLs) shows that the
   **sole** load-blocking gap is `xul.dll`'s by-ordinal import of `oleaut32` **ordinal 327**,
   which Windows 2000 does not export (its export table jumps from
   `GetVarConversionLocaleSetting` at 326 straight to `VarDateFromUdate` at 330 — 327 is an
   empty slot). Without it the loader cannot bind `xul.dll` and the process dies at start-up
   with *"The ordinal 327 could not be located in OLEAUT32.dll"*. On Windows XP SP3 ordinal 327
   is **`SetOaNoCache`** (Firefox's COM process runtime calls `::SetOaNoCache()` at start-up to
   switch the BSTR cache off); **`ExOleaut.dll`** implements it with XP's meaning (see the module
   table and `modules/exoleaut/exoleaut.c`), and the augmented oleaut32 forwards ordinal 327 to
   it. (Earlier releases filled ordinal 327 with `VarDateFromUdateEx`. That was wrong:
   `VarDateFromUdateEx` is ordinal 319, which Windows 2000 already exports, and binding a
   parameterless call to a four-parameter routine that pops sixteen bytes corrupts the
   caller's stack.)

### oleaut32 is a KnownDLL — the fix goes in system32, additively

oleaut32 **is a KnownDLL** on Windows 2000, so — exactly like `kernel32`/`user32`/`advapi32`
— it cannot be overridden from an application directory: the loader always maps a KnownDLL
from the `\KnownDlls` section, which is rebuilt at boot from the copy in `system32`. (An
app-local `C:\MYPAL\oleaut32.dll` is therefore silently ignored; this was confirmed on the
image — placing the augmented copy only in `C:\MYPAL` left the ordinal-327 dialog, and only
replacing `system32\oleaut32.dll` plus a reboot resolved it.) So the augmented oleaut32
replaces `%SystemRoot%\system32\oleaut32.dll` in place and `ExOleaut.dll` is deployed alongside it
in `system32` (`tools/fat_sys32_deploy.py` does the in-place FAT replacement, reusing the
directory slot so no duplicate entry is created), after which a reboot rebuilds the KnownDlls
section with ordinal 327 present.

The change is **additive** — oleaut32's original code and all 360 named exports are
byte-for-byte intact: Windows XP's additions fill previously-empty ordinals (327 and the
VT_I8/VT_UI8 conversions), the Variant/SafeArray/BSTR exports ExOleaut extends lead to it with
each original kept at an ordinal-only alias, and a new `.exfwd` export section is appended. This is the same, already-proven mechanism the image uses for
the Office KnownDLLs (`kernel32`/`user32`/`advapi32` on this image each already carry an
`.exfwd` section), so every other program keeps oleaut32's original behavior unchanged. The
subsystem-version **gate** relaxation remains in-memory copy-on-write only (never on disk);
forwarder augmentation of a KnownDLL — adding an export where Windows 2000 left a gap — is the
distinct, additive mechanism used wherever a per-application override is impossible.

### The WebGL / Direct3D path

The sweep also reports a block of security-enhanced CRT functions (`sprintf_s`, `wcscpy_s`,
`_ftol2`, `__CxxFrameHandler3`, …) imported from `msvcrt` **only** by `d3dcompiler_47.dll`,
and `d3d9.dll` imported **only** by `libGLESv2.dll`. These are the ANGLE / WebGL
hardware-acceleration path, which is loaded on demand (never at start-up). Windows 2000 had no
Direct3D 9 at all; with ExWrapper and the user's Windows XP SP3 media it now has Windows XP's own
(see "Direct3D 9" in the Office section), so `libGLESv2.dll`'s import is satisfied, and since
2026-12-23 `d3dcompiler_47.dll`'s CRT functions are provided too -- Windows Vista's
bounds-checked functions, `_ftol2` and its C++ / EH4 exception handlers, in ExMsvcrt and
forwarded by the augmented msvcrt (`DEFERRED_LOWLEVEL.md` B11, E6). They are Vista's, not XP's:
this copy of the compiler does not load on Windows XP SP3 (its msvcrt has no `strnlen`; Mypal
uses `D3DCompiler_43.dll` there). On Windows 2000 ANGLE's shader compiler loads and compiles
shaders (shader models 2 and 4, checked with its own D3DDisassemble). WebGL itself on Windows
2000 has not been tried.

### Windows Vista's exception handlers in ExMsvcrt

ExMsvcrt's C++ handler (`__CxxFrameHandler3` / `__CxxFrameHandler2`) and EH4 handler
(`_except_handler4_common`) are Windows Vista SP2's code, and they run on Windows 2000's msvcrt
rather than beside it: the exception a catch block handles ("throw;") is kept in Windows 2000
msvcrt's own per-thread fields -- recognized at run time by the handlers set_terminate,
set_unexpected and _set_se_translator install, not assumed --, the translator is read through
the runtime's own setter, terminate() / unexpected() / _CxxThrowException are the runtime's.
A program's Visual C++ 6 frames (Windows 2000's `__CxxFrameHandler`) and its Visual C++ 2005
frames (ExMsvcrt's) therefore interleave, a throw from either reaching catch blocks of both.
What Vista's runtime added per thread (uncaught_exception's count, the specification of an
unexpected() call, the rethrow flag, the chain of catch blocks) is ExMsvcrt's own TLS block.
The routines that set another function's EBP and ESP or relink fs:[0] (funclet calls, the
catch and translator guard registrations, `_local_unwind4`) are Vista's instruction for
instruction in assembly (`exmsvcrt_cxxeh.S`, `exmsvcrt_eh4.S`); the C parts' own guarded blocks
use Windows 2000 msvcrt's `_except_handler3`.

### Deploying and running Mypal

`build/augment_oleaut32.sh` produces the augmented `oleaut32.dll`; it replaces
`%SystemRoot%\system32\oleaut32.dll` in place and `ExOleaut.dll` is added to `system32` with
`tools/fat_sys32_deploy.py`. Mypal's own files go in `C:\MYPAL`: the ~69 top-level files
(xul.dll, mozglue, the UCRT apiset shims, …) with `tools/fatdeploy_mypal.py`, and the
**subdirectories** — above all `browser\omni.ja` (the ~11 MB browser-application resource
archive: the browser window itself, the built-in add-ons list, session-store defaults), plus
`defaults\pref\channel-prefs.js`, `fonts\` and `browser\VisualElements\` — with the recursive
`tools/fatdeploy_tree.py`. (Deploying only the flat top-level files makes Gecko's *toolkit*
start and run JavaScript but then shut down cleanly with `NS_ERROR_FILE_NOT_FOUND` for the
built-in add-ons, because the browser application in `browser\omni.ja` is absent — so the whole
tree must be deployed.) After a reboot rebuilds the KnownDlls section, the image's start-up
batch runs the standard spoof sequence and launches `C:\EXSPOOF.EXE C:\MYPAL\mypal.exe
-no-remote`. With ordinal 327 resolved, the static import closure of the entire Mypal binary set
is satisfied and `xul.dll` binds on Windows 2000.

### Result — Mypal 78 runs on Windows 2000

With the one shim (`ExOleaut`), the complete resource tree, and the NSS-crypto autoconfig in
place, **Mypal 78 runs on Windows 2000 with a working browser window.** `ExSpoof` launches and
XP-SP3-spoofs the process; the loader binds every import (ordinal 327 through `ExOleaut`); Gecko
initializes; the browser application loads from `browser\omni.ja`; and the **New Tab page renders
fully** — the Search-the-Web box and the Top Sites tiles with their favicons — inside the normal
Firefox-78 chrome (tab bar, back/forward/reload/home, address bar, hamburger menu), with a
"Mypal" button on the taskbar. It is stable across a multi-minute run with no crash, and its
multiprocess (e10s) content/GPU children are created, shimmed and run without faulting. Gecko
writes a full persistent profile (NSS cert databases, the `places`/`favicons`/`cookies` SQLite
stores, prefs). The VM has no NIC, so only local/chrome pages render, but the engine, layout and
image decoding are all exercised. See `DEFERRED_LOWLEVEL.md` for the ordinal-327, resource-tree
and crypt32 investigations.

## Implemented so far — kernel32 (validated on Windows 2000 + XP)

### Batch 1 — process, module and system information

| Function | Implementation |
|---|---|
| `GetProcessId` | `NtQueryInformationProcess(ProcessBasicInformation)` → `UniqueProcessId` |
| `GetProcessHandleCount` | `NtQueryInformationProcess(ProcessHandleCount)` |
| `CheckRemoteDebuggerPresent` | `NtQueryInformationProcess(ProcessDebugPort)` ≠ 0 |
| `GetModuleHandleExW` | by name via `GetModuleHandleW`; by address via `VirtualQuery`→`AllocationBase`; honours PIN / UNCHANGED_REFCOUNT |
| `GetModuleHandleExA` | ANSI name → Unicode through `CP_ACP`, then the W path |
| `GetNativeSystemInfo` | `GetSystemInfo` (W2K has no WOW64) |
| `IsWow64Process` | always FALSE (no 64-bit Windows 2000) |

(`GetSystemWindowsDirectoryW/A` are also exported, but the comparative test showed
Windows 2000 SP4 already provides them natively, so the shim versions are never used
there — kept only for pre-SP4 completeness.)

### Batch 2 — runtime pointer encoding and system timing

| Function | Implementation |
|---|---|
| `EncodePointer` / `DecodePointer` | forwarded on to ntdll's `RtlEncodePointer` / `RtlDecodePointer`, as Windows XP SP2's kernel32 forwards them: one cookie per process, whichever DLL a program asks; `Decode(Encode(p)) == p` |
| `EncodeSystemPointer` / `DecodeSystemPointer` | forwarded to ntdll's `RtlEncodeSystemPointer` / `RtlDecodeSystemPointer`, as on XP: the machine's cookie, SharedUserData->Cookie, set by ExNtos.sys as XP SP2's kernel sets it, so the round-trip holds across processes (DEFERRED_LOWLEVEL.md A17) |
| `GetSystemTimes` | sums `NtQuerySystemInformation(SystemProcessorPerformanceInformation)` across all CPUs |
| `WTSGetActiveConsoleSessionId` | the console session, which is 0 on single-session Windows 2000 |

### Batch 3 — interlocked singly-linked list (SList)

| Function | Implementation |
|---|---|
| `InitializeSListHead` | zero the 8-byte list head |
| `InterlockedPushEntrySList` | push one node; returns the previous head |
| `InterlockedPopEntrySList` | pop the head node (LIFO); NULL when empty |
| `InterlockedFlushSList` | detach and return the whole chain |
| `QueryDepthSList` | current element count |

Thread-safe via a lightweight spinlock, which (unlike the native lock-free form)
has no pop-time fault window — the right trade for a compatibility shim.

### Batch 4 — thread, process and path queries

| Function | Implementation |
|---|---|
| `GetThreadIOPendingFlag` | `NtQueryInformationThread(ThreadIsIoPending)` |
| `GetSystemWow64DirectoryW` / `…A` | fail with `ERROR_CALL_NOT_IMPLEMENTED` — there is no WOW64 directory on 32-bit Windows (identical to native 32-bit behaviour) |
| `CheckNameLegalDOS8Dot3W` / `…A` | Windows XP SP3's code over ntdll's `RtlIsNameLegalDOS8Dot3` -- the file systems' own 8.3 rule, in the machine's OEM code page, the OEM form and "contains spaces" as XP gives them; the A form converted as every file function converts it (ANSI, or OEM after `SetFileApisToOEM`) |

`IsProcessInJob` was evaluated for this batch but **deliberately not shipped**: its
only primitive, `NtIsProcessInJob`, is a Windows XP addition that Windows 2000's
kernel does not provide, and job membership cannot be determined another way. Rather
than fabricate an answer, it is omitted so callers discover its absence just as they
would on a stock Windows 2000. The comparative test flagged this, which is exactly
what the method is for.

### Batch 5 — time-zone conversion

| Function | Implementation |
|---|---|
| `TzSpecificLocalTimeToSystemTime` | converts a local time in a given zone to UTC, computing daylight-saving membership from the zone's recurring transition rules (nth-weekday-of-month, both hemispheres) — all real date math, nothing approximated |

### How it is tested — the comparative method

One binary, `comptest.exe`, runs unchanged on both operating systems:

* On **Windows XP** every function exists in `kernel32`, so the harness resolves the
  **native** export.
* On **Windows 2000** `kernel32` lacks them, so it resolves the **shim** export from
  `ExKernel.dll`.

Each check is machine-independent — it compares a function's output against another
trustworthy source on the same machine (e.g. `GetProcessId` against
`GetCurrentProcessId`) — so a correct implementation yields the **same PASS/FAIL
verdict** on both. Identical verdicts prove the shim matches native.

Result: **all checks PASS on both Windows XP (native) and Windows 2000 (shim)**, with
machine-specific values differing correctly (PID, handle count, kernel32 base address).

## The ExWrapper GUI installer (`ExWrapperSetup.exe`)

For an end user, the whole suite installs once, permanently, from a single native Windows 2000
GUI installer — `modules/exsetupgui/exwrapsetup.c`, built by `build/build-setup.sh` and packaged
by `build/assemble_package.sh` into a distributable folder. One binary is both the installer and
the uninstaller (run it with `/uninstall`), and, like everything else here, it imports **only
functions stock Windows 2000 already exports** (it is what puts the shims in place, so it cannot
depend on them) and hardcodes no paths (system32, Program Files and the Start Menu are all read
from the OS, so it is correct whether the system drive is `C:` or not and whether the Windows
folder is `WINNT` or `Windows`).

Before any of the steps below it **enforces the Rollup 1 prerequisite** (see the top of this
README): it checks the running `ntdll.dll` revision (`>= 7006`) or the `KB891861` hotfix key and,
if Rollup 1 is absent, writes the localized "Rollup 1 required" message and aborts *before
touching anything* — silent-mode exit code `6`, GUI mode a message box — so a rejected install
changes nothing and never reboots. The **Internet Explorer 6 SP1 prerequisite** is enforced the
same way right after it (system32's `shlwapi.dll` and `urlmon.dll` at 6.0.2800.1106 or later;
exit code `7`). (`/uninstall` is exempt: it only restores the saved originals.)

Every run, GUI or silent, appends its transcript to **`ExWrapperSetup.log` in the Windows folder**
(where Windows 2000's own updates keep theirs; `%TEMP%` when setup lacks the rights it then
reports), after a header line with the run's kind and time, in UTF-16 so every Windows 2000
language reads back as written; the uninstall adds its run and leaves the file, as Windows' update
logs stay. Setup sends nothing to a serial port unless `/serial` asks for the silent transcript on
COM1 as well (the test machines' capture): on a real machine COM1 may drive a UPS, whose serial
protocol takes single letters as commands.

What it does, with an honest per-step log and a progress bar (or, with `/silent`, no window and
an exit code -- the number of steps that reported a problem -- for unattended / scripted
installs):

1. Copies the ExWrapper API modules (`Ex*.dll` + `uxtheme.dll` + `Bcrypt.dll`) into system32
   (on an upgrade, a module replacing an earlier copy is swapped in at the restart with the
   augmented system DLLs, staged as `<module>.new`, so that no process mixes new and earlier
   modules before it -- `ReplaceModuleAtRestart`; no module or program imports a name ExWrapper
   adds to a system DLL, which `tools/check_module_imports.py` checks when the package is
   assembled)
   (and `wmiutils.dll` into `system32\wbem`). When the package carries them -- taken from the
   user's own Windows XP SP3 media, never shipped by ExWrapper -- it also installs XP SP3's own
   side-by-side assemblies (`winsxs\`: GDI+ and the system default assembly) into the WinSxS
   store, and XP SP3's own system32 files Windows 2000 does not ship (`xpsys\`: `msvcp60.dll`,
   the Visual C++ 6.0 C++ runtime Office's ink components import; `faultrep.dll`, XP's error
   reporting, which Office's ink analysis imports, with `dwwin.exe` and `dumprep.exe` -- and,
   with `faultrep.dll`, the event sources XP registers for it; `credui.dll`, XP's credential
   prompt, which Outlook and SharePoint Workspace load for their password dialogs; `d3d9.dll`,
   `d3d8.dll` and `d3d8thk.dll`, XP's DirectX 9.0c core runtime, which PowerPoint's graphics
   engine calls; the Windows Media Format runtime -- `wmvcore.dll`, its codecs as DirectX Media
   Objects, `msdmo.dll`, the DRM client --, which After Effects CS4 and every Format SDK
   program need) into system32 as **shared
   files**: a copy of the same or a newer version another program installed is kept, an older
   one is updated, ExWrapper's use is counted under `HKLM\SOFTWARE\Microsoft\Windows\
   CurrentVersion\SharedDLLs`, and the uninstaller removes a file only when no other program
   counts on it and it is still the version ExWrapper counted. The Direct3D runtime is the
   exception: a `d3d9.dll`, `d3d8.dll` or
   `d3d8thk.dll` another program installed (a DirectX 8.1 or 9.0c redistributable) is left
   exactly as it is, whatever its version, with no reference and no record; so is the DMO
   runtime. The Windows Media Format runtime is one unit, set up as XP's `wmfsdk.inf` sets it
   up (its COM servers registered in XP's order, the Format SDK's codec lists written), or left
   exactly as it is when another program installed one (Windows Media Player 9 Series for
   Windows 2000); its DRM client replaces Windows 2000's own protected `drmclien.dll` and
   `drmstor.dll` through step 2's catalog, and the uninstaller puts Windows 2000's back
   (DEFERRED_LOWLEVEL.md B40). MSXML 6.0 (`msxml6.dll`, `msxml6r.dll`) is one more shared
   component, registered as XP's syssetup.inf registers it, and MSXML 3.0 (`msxml3.dll`) one more
   protected file that XP's newer one replaces, unless Windows 2000 has got a newer one still
   (DEFERRED_LOWLEVEL.md B50). Likewise, from the user's own Windows XP Tablet PC Edition 2005
   Disc 2 (`tabletpc\`, `tools/tabletpc_payload.py`), **InkBall and the Tablet PC ink
   platform**, where Windows XP's tabletpc.inf puts them: `inkball.exe` and the pen input
   server `wisptis.exe` in system32, `inkball.chm` in `<Windows>\Help`, `InkObj.dll` and
   `TpcPs.dll` in `<Common Files>\Microsoft Shared\Ink`, as shared files; the ink platform
   registered as XP registers it (from RunOnce after the restart, the DLLs at once on an
   upgrade), the "InkBall" shortcut among Windows 2000's own games (the group the machine's
   games.inf names); an ink platform another program installed (Office 2010's) left to it
   (installer Section 10l, DEFERRED_LOWLEVEL.md B41). The COM servers' own DllRegisterServer /
   DllUnregisterServer are called in the installer's process as regsvr32 calls them, with OLE
   initialised for the call -- an ATL server removes nothing without it.
2. Adds Windows XP's functions to **this machine's own system DLLs** (kernel32, user32,
   advapi32, ntdll, shell32, oleaut32, urlmon, gdi32, setupapi, … -- 28 of them). The package carries no
   system DLL, only `sysaug\sysdlls.recipe`: the export-table edits (forwarders to the `Ex*` modules, a few
   redirected exports whose originals stay reachable at ordinal-only aliases, names for
   ordinal-only functions, Windows XP's names for functions Windows 2000 exports under another
   name -- "synonyms": setupapi's StringTableInitialize is Windows XP's pSetupStringTableInitialize,
   the same code, and the augmented setupapi exports both names at one address -- and a few ROUTINES -- short code inside the DLL itself,
   `tools/sysdll_routines.py`: Windows XP's NtOpenProcessTokenEx / NtOpenThreadTokenEx,
   ntdll's own NtWaitForMultipleObjects rerouted to answer a satisfied wait for all objects as
   Windows XP's kernel does, ntdll's own NtQuerySystemInformation and
   NtQueryInformationProcess rerouted to ask `ExNtos.sys` for the answers only the kernel has,
   Windows XP's fast system call block -- KiFastSystemCall, KiFastSystemCallRet,
   KiIntSystemCall -- byte for byte, a header-less routine with entries inside it, and
   DbgUiRemoteBreakin, the thread Windows XP's DebugBreakProcess starts in another process)
   that `tools/sysdll_recipe.py` derives from
   the build's augmentation.
   The installer applies them to the DLLs it finds -- Windows' own files, in the machine's
   language and at its update level (on an upgrade, the backed-up originals) -- makes Windows
   File Protection know the results by a catalog signed under a root created for this one
   installation (its private keys are destroyed as soon as the catalog is signed), and swaps
   them in, backing up each original for the uninstaller. Before anything changes, Setup
   checks that the disk has room for all of it (DEFERRED_LOWLEVEL.md B42). The system files
   are replaced as a set: every one is prepared first -- its original backed up, the new file
   copied beside its target, both flushed to the disk (the only step that needs disk space) --
   and only when all are prepared is any put in place, by renames alone -- the file in use
   renamed aside, which NTFS allows even for a mapped `ntdll.dll` or `kernel32.dll`, the staged
   copy renamed into its name -- so a failure can never leave a system file's name empty or
   half of the set replaced; running programs keep the copy they mapped until the restart.
   WFP's cache copy is updated first (the two cache copies WFP holds open by one move at the
   restart). Only a file that cannot even be renamed is swapped at the restart, with the
   Session Manager's `AllowProtectedRenames` set for that boot (Windows 2000's smss refuses
   -- and deletes -- a restart-time move onto a WFP-protected file without it). Every
   operation queued for the restart is a single move of a staged copy or a delete, so a boot
   that crashes after working through the queue, and works through it again at the next
   start, changes nothing the second time. A DLL the recipe does not fit keeps its own file. It then registers **Windows XP SP3's ten algorithm
   entries Windows 2000's crypt32 lacks** -- the SHA-2 hashes, the sha256RSA / sha384RSA /
   sha512RSA signatures with XP's provider type PROV_RSA_AES, the NoSign entries and the X.500
   SERIALNUMBER attribute -- through crypt32's own `CryptRegisterOIDInfo`
   (`modules/exsetupgui/exoidinfo.c`), so that crypt32's unchanged code verifies SHA-2
   certificate signatures through ExAdvapi's PROV_RSA_AES provider as XP SP3's does (every web
   certificate today; Steam's browser); a registration the machine already has is left as it
   is, and the uninstaller removes those it made. It also registers **Windows XP's Network
   Location Awareness name space provider** in Winsock's catalog (`modules/exsetupgui/exnlareg.c`:
   WSCInstallNameSpace with XP's display name, provider GUID and name space 15, served by
   ExWsock.dll) and creates the all-users friendly names key XP has
   (SOFTWARE\Microsoft\Windows NT\CurrentVersion\Network\Location Awareness), unless the
   machine has them already; the uninstaller removes the provider and the key it created.
   Last, it installs **ExWrapper's kernel-mode part, `ExNtos.sys`** (the package's `drivers\`;
   `modules/exntos/exntos.c`) into `system32\drivers` as the boot-start kernel driver service
   "ExNtos" (load order group "System Reserved": started first among the boot drivers, before
   the kernel loads any driver built for Windows XP; DEFERRED_LOWLEVEL.md A22) and starts it at
   once (started on a running machine, it reads only what the kernel keeps mapped of the
   drivers already loaded -- their discardable INIT sections are gone: B42): what Windows XP's
   kernel does for every program and no
   user-mode code can do in its place -- Windows XP's fast system calls (the processors'
   SYSENTER registers, an entry building the frame Windows 2000's own KiSystemService starts
   from, and SharedUserData's SystemCall / SystemCallReturn pointed at the augmented ntdll's
   KiFastSystemCall / KiFastSystemCallRet: from the restart that brings that ntdll, set up when
   smss is created, the moment XP's kernel looks them up); the processor feature SSE2 in the shared user data
   (`IsProcessorFeaturePresent(PF_XMMI64_INSTRUCTIONS_AVAILABLE)`, which Windows 2000's kernel
   never sets; Visual C++ 2015-built programs such as Mypal choose their SSE2 code from it), by
   XP's rule from every processor's CR4 and CPUID; and, through its device `\Device\ExNtos`,
   Windows XP's process and handle information answers of NtQuerySystemInformation (the size
   of a SystemProcessInformation answer too large for the caller's buffer, which Chrome 49's
   crash handler sizes its buffer from, and every process's image name whole, in any script;
   classes 57 and 64, and the NUMA classes 55 and 60 for Windows XP's kernel32 NUMA
   functions) and of NtQueryInformationProcess (a process's whole image file name,
   class 27, which psapi's GetProcessImageFileNameW / A give). A service of that name another
   program owns
   is left alone; an upgrade stops the driver (it puts back what it set) and starts the new
   one; the uninstaller stops it and removes the service and the file. Once its fast system
   calls are in service the driver stays until the restart, as XP's kernel keeps that path: an
   upgrade then puts the new file in place for the restart, and the uninstaller disables the
   service before deleting it.
3. Installs the tools (`ExSpoof`, `ExSpoofGui`, `ExCompatCfg`, `ExSvcAcctd`, `ExSvcHost`) into
   `%ProgramFiles%\ExWrapper`, plus a copy of itself so the uninstaller survives the media.
4. Registers the OS-version-spoof resident (`ExCompatCfg /enable`) and the Local Service /
   Network Service account host service (`ExSvcHost /install`, which also keeps XP's
   memory-condition events, XP's kill-on-job-close and XP's Network Location Awareness
   service).
5. Runs the **separate** Windows Installer 4.5 redistributable (shipped in `msi45\`, not merged
   into our files) under the version spoof (`ExSpoof /osver:5.1.2600 /sp:3 … /quiet /norestart`),
   waits for it, then **verifies `msi.dll`** — reporting the real on-disk version, and
   "pending restart" rather than a bare "Done" when 4.5 is not yet confirmed.
6. Creates Start Menu shortcuts — the spoofer (`ExSpoofGui`) and an uninstall entry — via the
   shell's `IShellLink`/`IPersistFile`.
7. Writes Add/Remove Programs registration and runs a verify pass, then offers the restart the
   KnownDLL swaps require.

Its entire UI is localized into the same **15 languages** as `ExSpoofGui`, selected from the
running Windows' UI language (with Arabic laid out right-to-left), from the shared
`include/exlang.h`. The uninstaller reverses every step from a registry record
(`HKLM\SOFTWARE\ExWrapper`), and in the one order that is safe -- every augmented DLL forwards
into the `Ex*` modules, so Windows' own files go back first and ExWrapper's go only after: it
refuses (changing nothing) while the install's restart is still due, since the swaps the install
queued for that restart would undo it; it stages Windows' original of every file the install
replaced and system32 still holds ExWrapper's version of -- an augmentation, or the very file
the install copied in (by the fingerprint the install recorded) -- while a file Windows put there
since stays, whatever its version: `shlwapi.dll` from an Internet Explorer update, say, or the
multiprocessor `ntdll.dll`, `kernel32.dll` and `winsrv.dll` that switching the computer from
"ACPI Uniprocessor PC" to "ACPI Multiprocessor PC" in Device Manager copies in -- the same
version as the uniprocessor builds the install backed up, whose LOCK prefixes are NOPs: on
several processors ntdll's own loader refuses those (STOP `c0000249` {UP/MP Image Mismatch} at
every start), so putting them back would leave a Windows that no longer starts; WFP's cache copy of such a file becomes Windows' file too where it was still
ExWrapper's augmentation (when staging fails, it stops having changed nothing); removes the shortcuts, the resident, the
services and the LSA package registration, puts the originals back live into system32 and
Windows File Protection's cache, and only then removes the modules, the WFP trust, the install
record and the folder (whatever is in use, at the restart). `harness/run-uninstall-check.sh` checks the result: Windows starts
again, every original is back byte for byte, nothing of ExWrapper is left.

The augmentation the recipe describes is the **union** of the project's two augmentation
campaigns — the Office/service-account set and the Mypal browser set — so one install supports
both (kernel32/user32 from the Mypal builds, which are supersets; a union advapi32 carrying the
Office `GetTokenInformation`/`Safer*`/`LsaLookupNames` redirects plus the Mypal `Cred*`
forwarders; ntdll/ws2_32/psapi/iphlpapi/dbghelp/shell32/wtsapi32 from Mypal; oleaut32 with
Windows XP's OLE Automation additions (SetOaNoCache at ordinal 327, VT_I8/VT_UI8); msvcrt/rpcrt4/dnsapi/msv1_0 from the Office set).

Validated on a real Windows 2000 image: a `/silent` install logs every step succeeding (the
test machines run it `/silent /serial`); the GUI
renders the welcome, progress and finish pages correctly; and the installer's self-check reports
the honest Windows Installer version.

**Windows File Protection knows the replaced files (2026-12-03; really since 2026-12-30).** On a
clean SP4 + Update Rollup 1 machine, Windows File Protection (WFP) is active and puts back any
protected system file it does not know. So the installer does what a service pack does: before the
first file is replaced, it installs a **catalog** of all of them -- the augmented system DLLs, Windows
Installer 4.5, MSXML 3.0, the Windows Media DRM client. The catalog and the certificates that vouch
for it are made on the machine, for this one installation (`modules/exsetupgui/exlocaltrust.c` +
`excatalog.c`: two 2048-bit RSA key pairs from CryptoAPI in verify-only contexts, every signature
checked before use, the private keys gone right after signing); no key and no certificate of the build
is in the package. The catalog is registered with `CryptCATAdminAddCatalog`
(`exwrapsys.cat`), its root goes into the machine's ROOT store, and the uninstall removes both.
What Windows 2000 wants of a catalog beyond a right signature -- its members in ascending order, the
subject type of program images, a signer for the components of Windows, the attribute OSAttr, a signer
that is not the root itself -- is told in `excatalog.c`, Section 5, and DEFERRED_LOWLEVEL.md B51.
Then the installer asks WFP's own question about every file (`exwfpverdict.c`); `wfptrust.log` names
one that would not be accepted, with the reason. `test/filetrusttest.c` (FILETRST.EXE) asks it about every
protected file of a machine, and has WFP put damaged ones right again.

With this in place, Office 2010's own XP-targeted `setup.exe` launches on the augmented W2K through
`ExSpoof` (whose loader-gate relaxation was made SP4/Rollup1-independent, see DEFERRED_LOWLEVEL.md)
and runs its GUI prerequisite check: Office's **MSXML 6.10.1129.0** requirement, which the
installer's MSXML 6.0 meets.

## Building

```
cd build && bash build.sh
```

Requires `clang` (i686-windows-msvc target), `lld-link`, and `llvm-dlltool`. Output:
`ExCore.dll`, the thirteen `Ex*.dll` modules, and `comptest.exe`, each passed through
`tools/fix_w2k_bss.py` (so the Windows 2000 loader commits zero-initialised globals and
the binaries carry no post-W2K header flags) and `tools/fix_forwarders.py` (so PE export
forwarders carry the exact `lz32.LZ…` target strings W2K expects).

## Deploying

Copy `ExCore.dll` plus whichever `Ex*.dll` modules an application needs into a directory
on its DLL search path (the application's own folder is searched first, which is the
simplest option). An application uses the shimmed functions either by resolving them with
`GetProcAddress`, or by having its import table redirected to the matching `Ex*` module.

## Source layout

```
  include/excore.h            shared Win32 types + ExCore public API
  core/excore.c  excore.def   ExCore.dll — shared runtime (resolver, CP_ACP, status map)
  modules/ex<area>/           one module per host DLL (exkernel, exntdll, exshell, …)
     <area>.c  <area>.def        each module's implementation + export table
  modules/exntos/             ExNtos.sys — ExWrapper's kernel-mode part (a boot-start driver:
                              Windows XP's fast system calls, exntos_fastcall.c; the SSE2
                              processor feature; \Device\ExNtos with XP's process and
                              handle information answers: exntos_procinfo.c (with class 27, a
                              process's image file name), exntos_imagename.c -- XP's whole image
                              names, kept per process --, exntos_handleinfo.c; the NUMA classes
                              55 and 60, exntos_numa.c; Windows XP's debug-print
                              filter, exntos_debugfilter.c; Windows XP's exports for
                              drivers, exntos_exports.c, in tables inside the kernel's, the
                              HAL's and the libraries' own images, exntos_exporttable.c,
                              and the parts behind them: the
                              video port's exntos_videoprt.c, its DualView
                              exntos_dualview.c and exntos_displaychange.c, the HID class
                              driver's exntos_hidclass.c, ...; Windows XP's device
                              control codes, exntos_ctlcodes.c (how a request reaches its
                              handler) and a file for each kind of device, a
                              notebook's panel among them, exntos_brightness.c, and
                              dynamic disks, exntos_dynamicdisks.c (their database is
                              read by exntos_ldm.c); USB transfers of any length,
                              exntos_usbtransfer.c; what a USB device says of itself,
                              exntos_usbmsdescriptors.c;
                              exntos_codecheck.c, which
                              finds routines and offsets in the running system's code)
  modules/exwbem/             wbem\ExWbem.dll — WMI's locator, Windows XP's proxy of a namespace
                              (queries with LIKE among it) and the event system's, WMI's objects
                              as text
  modules/exncobjapi/         ncobjapi.dll — WMI events of programs that do not use COM
  modules/exwmicookr/         wbem\wmicookr.dll — the formatted performance classes
  modules/exwmiprv/           wbem\ExWmiPrv.exe — the host of Windows XP's WMI providers, and
                              a provider of its own for drivers' methods with lists
  tools/sysdll_routines.py    the routines placed inside augmented system DLLs (code, not
                              forwarders: XP's token-open services, ntdll's wait-all answer,
                              ntdll's NtQuerySystemInformation and NtQueryInformationProcess
                              asking ExNtos.sys, XP's KiFastSystemCall block, the break-in
                              thread DbgUiRemoteBreakin)
  test/comptest.c             comparative test harness (W2K-shim vs XP-native)
  test/result_w2k.txt         captured Windows 2000 run (all SHIM, all PASS)
  test/result_xp.txt          captured Windows XP run   (all NATIVE, all PASS)
  tools/fix_w2k_bss.py        Windows 2000 loader PE fix-ups
  tools/fix_forwarders.py     PE export-forwarder target-string fix-ups
  tools/pe_exports.py         PE export extractor (used to compute the deltas)
  delta/*.missing.txt         per-DLL lists of XP functions missing from W2K
  build/build.sh              data-driven cross-build script (the MODULES list)
  dist/                       the built ExCore.dll + Ex*.dll + comptest.exe
```
