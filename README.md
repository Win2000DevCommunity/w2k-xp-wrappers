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

## What runs on Windows 2000 with ExWrapper today

Each of these was installed and run on Windows 2000 SP4 + Update Rollup 1 through the
ExWrapper installer, and compared with the same program on Windows XP SP3 (the sections
below and `HANDOFF/STATUS.md` give the details and the test runs):

- **Microsoft Office 2010 Professional Plus** -- the complete installation, its licensing
  service as the real NETWORK SERVICE, all ten applications started, Word, Excel, Access and
  Publisher documents created, saved and opened again ("Running Office 2010" below).
- **Web browsers built for Windows XP** -- Mypal 78, Google Chrome 49 with its sandbox,
  Supermium as on XP ("Running Mypal 78" below; `HANDOFF/STATUS.md`).
- **Adobe Creative Suite 4** (30-day trials from Adobe's discs) -- Photoshop CS4 Extended with
  the 11.0.1 update, Bridge, the ExtendScript Toolkit, Device Central, Adobe Drive and After
  Effects CS4 ("Running Adobe Creative Suite 4" below).
- **The .NET Framework 2.0, 3.0, 3.5 and 4.0** through their own installers, Windows Forms
  and WPF programs (`HANDOFF/STATUS.md`).
- **InkBall** from Windows XP Tablet PC Edition 2005, with its ink platform ("InkBall"
  below).
- **MSConfig and the games of Windows XP that Windows 2000 does not have** -- Hearts, Spider
  Solitaire and the Internet versions of Backgammon, Checkers, Hearts, Reversi and Spades
  ("MSConfig and the games of Windows XP" below).
- **AnyDesk 9.8**, installed as a service, its sessions as on XP; **the last Windows XP Steam
  client** starts and its built-in browser works (work in progress).
- **VirtualBox's Guest Additions** 7.2.20 -- shared folders, clipboard, mouse integration,
  screen size and seamless windows, whichever is installed first, they or ExWrapper (tested
  on a machine with VirtualBox's display and guest device emulated: DEFERRED_LOWLEVEL.md B55).
- **Setup programs and packages made for a newer Windows** -- Windows Installer 4.5 comes with
  ExWrapper's installer, and a right click, "Run as newer NT", finds the Windows a program or a
  package needs ("Run as newer NT" below).
- **What XP-era programs import**, audited from their import tables (Git for Windows 2.10,
  MPC-HC, Notepad++, CMake, WinMerge, Python 2.7 extensions, ... -- 980 images): the Windows
  XP functions they ask for are exported, except Windows XP's debug objects
  (DebugSetProcessKillOnExit, Git's ldd.exe: DEFERRED_LOWLEVEL.md A2) and three domain
  functions of the Credential Manager (pywin32's win32cred.pyd: B4), which are still open
  ("What XP-era programs import").
- **Drivers built for Windows XP** that import Windows XP's kernel routines -- Windows XP's
  own HTTP Server API driver (http.sys), Adobe Drive's file system driver, the kernel
  routines Kaspersky Anti-Virus 2019's drivers import: ExNtos.sys publishes Windows XP's
  kernel names, each with Windows XP's code (the module table, ExNtos). That includes
  every name BlackWingCat's extended kernel (KB979683 v16e2) adds to Windows 2000 -- the
  kernel's (partition routines, deferred StartIo, bug check reason callbacks, job objects,
  tokens, ...) and those of the driver libraries ndis.sys, scsiport.sys and videoprt.sys
  -- written from Windows XP's own code, none of his. HID minidrivers built for Windows XP
  whose cordless device comes and goes (HidNotifyPresence) get Windows XP's hidclass.sys
  behaviour, and the class driver leaves memory with the last of them. Display drivers built
  for Windows XP get its DualView (VideoPortCreateSecondaryDisplay): one adapter, two
  independent displays, on Windows 2000's own desktop (DEFERRED_LOWLEVEL.md A31).
- **Drivers made with Microsoft's driver frameworks** -- the User-Mode Driver Framework 1.9, the
  Kernel-Mode Driver Framework and WinUSB -- through Device Manager or the "Found New Hardware"
  wizard: the driver's own INF, its own co-installers and Microsoft's signed files as they are,
  a driver whose process crashes started again as on Windows XP, USB transfers of any length
  (DEFERRED_LOWLEVEL.md A35, B56).
- **Windows Media Player 10 for Windows XP, and with it portable media players and telephones
  (MTP)** -- Microsoft's own setup, started with "Run as newer NT". A player that is plugged in
  says itself what it is, gets Microsoft's driver without a question and shows on the player's
  Sync page; its files are read through the User-Mode Driver Framework 1.0. It stands in My
  Computer, too, as on Windows XP: open it, copy music to it and from it; it goes from the
  window when it is pulled out and comes back when it is plugged in
  (DEFERRED_LOWLEVEL.md A36, B60, B61).
- **What scripts and administration tools ask Windows for.** Windows XP's **WMI**: the 56 classes
  of `root\cimv2` that Windows 2000 does not have (Win32_PingStatus, Win32_LoggedOnUser,
  Win32_PhysicalMedia, Win32_PnPSignedDriver, ...), what Windows XP added to the others (a
  process's command line, a network connection's name), the formatted performance classes
  (the processor's load in percent), the events of starting processes and of services that
  start, stop and fail, the event consumers, the programs that show objects and events of
  their own (the .NET Framework, WCF, ASP.NET),
  `wmic.exe` and the newer scripting objects ("Windows XP's WMI" below). Windows XP's
  **device control codes** for disks, partitions, volumes (also those on dynamic disks),
  CD-ROM drives, IDE channels and USB hubs (DEFERRED_LOWLEVEL.md A33), and its **event
  tracing**, for programs and for drivers (A24, B5).
- **A faster start.** At every start Windows 2000 waits for things Windows XP does not wait
  for: about five seconds per IDE channel for a second drive that is not there, then at the
  logon for the network's address, for slow services, for the sound card and -- with Office
  2010 installed -- for the last automatic service before the desktop appears. With ExWrapper
  it follows Windows XP's rules: on the test machine, which logs on by itself, the Start
  button is there 14 seconds after the system started instead of 28 (DEFERRED_LOWLEVEL.md
  "Start-up and logon time, with and without ExWrapper", A32 and "The logon waits only for
  what it needs").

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

## Prerequisite — **enough free disk space**

Setup also measures the free space before it changes anything. Its first page shows what it
needs and what is free on each drive that receives files -- the drive of the Windows directory,
and those of Program Files and Common Files when they are on another one --, and when a drive has
too little it stops with a localized message naming that drive, the megabytes it needs there and
the megabytes free (silent-mode exit code `8`; an unattended run writes the figures to its
transcript). The package itself is measured each time, so whatever is added to it later counts by
itself. What Setup asks for is an upper bound: every file of the package once, a second copy of
each system file it replaces (Windows keeps its own copy, renamed aside, until the restart deletes
it), two more copies of those on the install directory's drive (the backup of Windows' original
for the uninstaller, and the augmented copy it keeps) and 64 MB left over for Windows itself --
about **160 MB on the system drive** for a typical Windows 2000. An
install that ran out of space part-way once left a machine that no longer started
(`DEFERRED_LOWLEVEL.md` B42); since then every copy Setup makes is on the disk before it is used,
the system files are replaced as a set (all of them, or none), and nothing it queues for the
restart can do harm if Windows works through the queue twice.

To free space on a full system drive: empty the Recycle Bin, delete what is in your Temp folder
(`%TEMP%`, under `Documents and Settings\<you>\Local Settings\Temp`), or make the paging file
smaller (System Properties → Advanced → Performance Options → Virtual memory: a paging file of
1.5 times a large memory can take gigabytes), then restart and run Setup again.

**If an earlier ExWrapper install crashed and Windows no longer starts** ("The Windows Logon
Process system process terminated unexpectedly", or a file reported as "not a valid Windows
image"): start the computer from the Windows 2000 CD, choose Repair → Recovery Console, and copy
Windows' own files back from `Program Files\ExWrapper\backups` (the ones whose size is right --
a file of zeros is no backup) or from the CD, then `disable ExNtos`. The DEFERRED_LOWLEVEL.md B42
entry lists the commands; a file the crash left behind in the restart queue (for example
`rpcrt4.dll`) is put in place a second time as `<file>.new` so the queue finds the right file.
Free some disk space, then run the new Setup: it recognizes what the stopped install left.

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
     ├── ExKernel.dll   kernel32 additions   (base 0x5C040000)
     ├── ExAdvapi.dll   advapi32 additions   (base 0x5C080000)
     ├── ExNtdll.dll    ntdll additions      (base 0x5C0C0000)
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
     ├── wbem\wmiutils.dll  XP's WMI path + WQL parsers (base 0x5C580000) ← ExWmiutils
     │                  (a COM server: no ExCore dependency, registered by the installer)
     ├── wbem\ExWbem.dll    WMI's locator with XP's connection flags (base 0x5C780000)
     │                  (CLSID_WbemLocator's server, around Windows 2000's own wbemprox.dll),
     │                  XP's proxy of a WMI namespace, WMI's objects as XML text, the
     │                  registrar for programs' own providers;
     │                  a COM server registered by the installer
     └── wbem\wmicookr.dll  XP's formatted performance classes (base 0x5C880000) ← ExWmicookr
                        (a COM server: the WMI service and programs' refreshers load it)

  plus standalone executables / residents (not host-DLL shims):
     ExSvcHost.exe   LocalSystem bridge service (runs programs as S-1-5-19/20)
     ExSvcAcctd.exe  service-account preparer + ObjectName watcher
     ExSpoof.exe     per-process OS-version spoofer (PEB; XP SP3 by default, with /newer the
                     Windows the program needs), its target created with ExKernel's
                     side-by-side process creation (manifest, Known DLLs)
     ExCompat.dll    registry-driven, per-application OS-version shim (resident)
     ExCompatCfg.exe command-line tool to manage ExCompat's saved entries
     ExSpoofGui.exe  friendly classic-Windows front-end over ExSpoof/ExCompatCfg, and "Run as
                     newer NT" in the menu of programs and packages
     ExWerFault.exe  the AeDebug crash handler: Vista's application recovery and restart
     wbem\ExWmiPrv.exe  WMI's provider host: Windows XP's WMI providers run in it; it also
                     asks the programs that have a provider of their own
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

### Modules implemented so far (all validated W2K-shim == XP-native)

| Module | Host DLL | Functions | Highlights |
|---|---|---|---|
| ExKernel | kernel32, psapi | 128 | **GetSystemTimes, GetProcessHandleCount, CheckRemoteDebuggerPresent** (Windows XP SP3's own code, ported; exported by the augmented kernel32 for every program: process monitors, crash reporters, debugger checks), **Set/GetDllDirectoryW/A** (process DLL-directory string, exact XP get/set contract), process/module info, **GetModuleHandleEx** (`exkernel_modulehandle.c`: Windows XP's; finding a module and taking the reference are one step; B64), GetSystemRegistryQuota, **AddVectoredExceptionHandler** (→ExNtdll), **Side-by-Side activation contexts (12): CreateActCtxW/A, Activate/Deactivate/GetCurrentActCtx, AddRef/Release/ZombifyActCtx, QueryActCtxW, FindActCtxSectionStringW/A, FindActCtxSectionGuid** (manifest parser in exsxs.c; every lifetime/activation/query/find operation delegates to the ntdll Rtl*ActivationContext engine in ExNtdll, the XP architecture; QueryActCtxW maps its flags to ntdll's as XP's does, and the loader's DLL manifest prober -- XP's BasepProbeForDllManifest -- is given to ExNtdll for the module forms, DEFERRED_LOWLEVEL.md B44), **AttachConsole** (Windows XP's: the calling thread names the process whose console it joins to ExConsrv in csrss, then Windows 2000's own AllocConsole is attached there and sets the process up as XP's AttachConsole does -- `exkernel_console.c`; ATTACH_PARENT_PROCESS, XP's errors; `test/attachconsoletest.c`, the same 16 answers as XP SP3; beyond XP, a standard handle XP's answer names that the attached process does not have -- cmd.exe's handle 7 after `> file 2>&1` -- gets the console's own CONIN$ / CONOUT$, so the Adobe CS4 installers, which write to it unchecked, start from any command prompt: DEFERRED_LOWLEVEL.md B37), **ConvertFiberToThread / ConvertThreadToFiber / DeleteFiber** (Windows XP's fiber conversion, `exkernel_fiber.c`: the augmented kernel32 forwards ConvertFiberToThread here and repoints the other two -- originals at ordinals 1139/1140 -- so the TEB byte HasFiberData is kept as XP keeps it; AnyDesk imports ConvertFiberToThread; `test/fibertest.c`, the same 11 answers as XP SP3), **Windows XP's kernel32 functions ExKernel had implemented without kernel32 exporting them, each brought to Windows XP SP3's own code and published** (DEFERRED_LOWLEVEL.md E; `test/xpkernel32test.c`, the same 161 answers as XP SP3): **CheckNameLegalDOS8Dot3W / A** (XP's code over ntdll's RtlIsNameLegalDOS8Dot3, the file systems' rule in the machine's OEM code page), **DebugBreakProcess** (XP's: ntdll's DbgUiIssueRemoteBreakin starts the break-in thread, ntdll's DbgUiRemoteBreakin -- code inside the augmented ntdll -- in the target, which breaks in only when a debugger will see it, swallows a breakpoint no debugger takes and frees its own stack: a process no debugger watches runs on), **GetCPFileNameFromRegistry** (XP's code over the machine's Nls\\Codepage key, with Windows Vista's bounded copy), **GetSystemRegistryQuota**, **Get/SetFirmwareEnvironmentVariableW / A** (XP's code over ntdll's Nt{Query,Set}SystemEnvironmentValueEx, which give Windows XP's x86 kernel's answer: ERROR_INVALID_FUNCTION once the arguments pass), **the NUMA functions: GetNumaHighestNodeNumber, GetNumaProcessorNode, GetNumaNodeProcessorMask, GetNumaAvailableMemoryNode, GetNumaProcessorMap, GetNumaAvailableMemory, NumaVirtualQueryNode** (XP's code over ntdll's NtQuerySystemInformation classes 55 / 60, which ExNtos.sys answers as XP's kernel does: one node holding every processor and all free memory; NumaVirtualQueryNode over the working set), **the geographical locations: GetGeoInfoW, GetUserGeoID, SetUserGeoID, EnumSystemGeoID** (XP's code over Windows XP SP3's geo.nls table, its 260 nations in its order, `exkernel_geo_data.c` from `tools/gen_exkernel_geo.py`; GEO_FRIENDLYNAME / GEO_OFFICIALNAME, kernel32's own translated resources on XP, not yet), and -- forwarded as XP's kernel32 forwards them -- **EncodeSystemPointer / DecodeSystemPointer, RestoreLastError** (to ntdll) and **the LZ family (14)** (to the machine's lz32.dll); EncodePointer / DecodePointer (on to ntdll's, one cookie), SList, time zones, **GetLogicalProcessorInformation** (the faithful XP wrapper over NtQuerySystemInformation class 0x49 in the ExNtdll foundation; synthesizes the single-package core/package/NUMA map from the live active-processor set), **SetThreadUILanguage** (XP SP3's console-language choice; MSO.DLL calls it through its optional-entry table without a NULL test), **CreateMemoryResourceNotification / QueryMemoryResourceNotification** (open and read Windows XP's `\KernelObjects\LowMemoryCondition` / `HighMemoryCondition`, which ExNtos.sys keeps as XP's memory manager does -- DEFERRED_LOWLEVEL.md A20), **IsProcessInJob**, **GetVolumePathNamesForVolumeNameW**, **CopyFileExW / CopyFileExA with Windows XP's copy flags** (the augmented kernel32 forwards both here; `COPY_FILE_ALLOW_DECRYPTED_DESTINATION` -- which the Windows 2000 engine refuses, its bit being a private PrivCopyFileExW flag there -- is honoured, every other bit XP refuses is refused, and the genuine routines, kept at kernel32 ordinals 1100/1101, do the copy; Office 2010's document cache CSI.DLL needs it -- `exkernel_filecopy.c`), the **Side-by-Side loader integration** (`exsxs_loader.c`: the WinSxS store, the process default and the **system default** activation contexts, CreateProcess/LoadLibrary redirection -- see DEFERRED_LOWLEVEL.md B2 --, and **Windows XP's rule that a process's activation contexts come before the Known DLLs**: inside CreateProcess the Known DLLs the new process's contexts redirect out of the system directory -- Common Controls 6.0's comctl32.dll -- are named to ExNtos.sys with the new process's handle, so its loader takes the assembly's file, DEFERRED_LOWLEVEL.md A30, `test/knowndlltest.c`; **Internet Explorer 6's shell modules keep the common controls of the Windows 2000 shell they live in**: CreateActCtx from the manifest of browseui.dll or shdocvw.dll in the system directory gives Windows 2000's answer (no context), so they use Windows 2000's comctl32 with Windows 2000's shell32, as on Windows 2000, `exsxs_shellmodules.c`, DEFERRED_LOWLEVEL.md B43; the window classes of a program's assemblies are Windows XP's versioned classes, in ExUser), and **Windows XP's process-shutdown semantics** (`exkernel_shutdown.c`: kernel32's call to ntdll!LdrShutdownProcess reported to ExNtdll, so `RtlDllShutdownInProgress` turns TRUE before the first DLL_PROCESS_DETACH as on XP; Windows 2000's MLang keeps XP's object lifetime -- its private heap is left to a terminating process -- which ends OneNote's crash report on closing) , **GetGeoInfoA** (XP SP3's: GetGeoInfoW then the ANSI code page; ICU's icuuc.dll -- Steam, Chromium Embedded), **GetSystemDEPPolicy / GetProcessDEPPolicy / SetProcessDEPPolicy** (Windows XP SP3's code with Windows 2000's answers -- the AlwaysOff policy from the shared user data, execution allowed and permanent for every process, XP's flag checks and then ERROR_ACCESS_DENIED for a change, the answer Chromium's sandbox accepts from a fixed policy; `exkernel_dep.c`), **GetPerformanceInfo** (psapi's: Windows XP's code over the same four system information classes, counting processes, threads and handles with XP's walk of the process list; the augmented psapi.dll forwards it; Chromium Embedded's memory statistics; `exkernel_psapi.c`), **EnumPageFilesW / EnumPageFilesA** (psapi's: Windows XP's walk of SystemPageFileInformation, each page file's sizes in pages and its name from the drive letter on, the callback's answer not ending the walk; Kaspersky Anti-Virus 2019's bl.ppl imports the A form; DEFERRED_LOWLEVEL.md B32), **GetProcessImageFileNameW / GetProcessImageFileNameA** (psapi's: Windows XP's code over NtQueryInformationProcess class 27, which ExNtos.sys answers -- the `\Device\HarddiskVolume1\...` name, XP's buffer and error rules, the ANSI form converted and counted as XP's psapi does; Mypal's xul.dll imports the W form; `exkernel_psapi.c`, `test/procimagetest.c`), **SetInformationJobObject / QueryInformationJobObject with Windows XP's JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE** (the augmented kernel32 forwards both here; Windows 2000's kernel refuses the flag, and Chromium's sandbox -- Steam's web helper -- sets it on every sandboxed process's job, so no page renderer could start: the genuine routines, kept at kernel32 ordinals 1137/1138, keep every other limit, the flag is set, reported and cleared as XP's kernel does it, with XP's refusals, and the ExSvcHost service ends every process of the job, exit code 0, when its last handle is closed; `exkernel_jobclose.c`, `test/jobclosetest.c`), **Windows Vista's application recovery and restart: RegisterApplicationRecoveryCallback, UnregisterApplicationRecoveryCallback, GetApplicationRecoveryCallback, ApplicationRecoveryInProgress, ApplicationRecoveryFinished, RegisterApplicationRestart, UnregisterApplicationRestart, GetApplicationRestartSettings, WerpInitiateRemoteRecovery** (Vista SP2's kernel32 code: the 0x10C8-byte block behind PEB offset 0x230, which Windows 2000's kernel leaves free, under Windows 2000's own PEB lock, the callback encoded with the machine's cookie so another process decodes it; a crash is handled by **ExWerFault.exe**, the AeDebug crash handler the installer sets: the program's callback run in it with Vista's progress window, the crash handed on to the debugger set before -- Dr. Watson -- or Windows 2000's own "Application Error" message, the program restarted with its command line; `exkernel_apprecovery.c`, `modules/exwerfault/`, `test/werrecoverytest.c`; DEFERRED_LOWLEVEL.md B21), and **ExWrapper's part of a Windows DLL that few programs load** (`exkernel_moduleparts.c`: with msi.dll comes ExMsi's part, DEFERRED_LOWLEVEL.md B53), **Windows XP's cache of programs that need no compatibility layer** (`exkernel_appcompatcache.c`: BaseCheckAppcompatCache and the seven functions around it, with Windows XP's shared memory and registry value), **SetFileShortNameW/A** (`exkernel_shortname.c`: another 8.3 name for a file; the work is done in ExNtos.sys) and, from Windows Server 2003 and Windows Vista, **SetEnvironmentStringsW/A and NeedCurrentDirectoryForExePathW/A** (`exkernel_environment.c`); `test/xpbasefunctionstest.c`, `test/shortnametest.c`; DEFERRED_LOWLEVEL.md B65, B66 |
| ExNtdll  | ntdll    | 181 | **bsearch and RtlGetNtVersionNumbers, exported by the augmented ntdll for every program** (Git for Windows 2.10, the last release for Windows XP: its MinGW-w64 programs import bsearch from ntdll, its MSYS2 runtime msys-2.0.dll RtlGetNtVersionNumbers): bsearch is Windows XP's -- the C runtime's algorithm, which probes and returns among equal keys differently from a textbook binary search; RtlGetNtVersionNumbers gives the running system's version as XP's gives its own build's, whatever version a program was given in its PEB, **The loader lock for system components (2): LdrLockLoaderLock / LdrUnlockLoaderLock** (Windows 2000's own loader lock, PEB->LoaderLock, with XP's argument checks, cookie and TRY_ONLY answers; Windows XP's faultrep.dll holds it), **Windows XP's lock-free SList, exported by the augmented ntdll (7): RtlInitializeSListHead, RtlInterlockedPushEntrySList, RtlInterlockedPopEntrySList, RtlInterlockedFlushSList, RtlFirstEntrySList, RtlQueryDepthSList, RtlInterlockedPushListSList** (XP's cmpxchg8b code with its depth and sequence counts, the pop's fault resumed as XP's is; kernel32's Interlocked*SList names reach the same code, so a list is one list whichever DLL a program asks -- WPF's milcore and wpfgfx import RtlInterlockedFlushSList), **Windows XP's filtered debug output (9): DbgPrintEx, vDbgPrintEx, vDbgPrintExWithPrefix, DbgQueryDebugFilterState, DbgSetDebugFilterState, Nt/ZwQueryDebugFilterState, Nt/ZwSetDebugFilterState** (XP's ntdll code; the filter is the kernel's, kept by ExNtos.sys from the "Debug Print Filter" key as XP's kernel keeps it; the Windows Imaging Component and WPF import DbgPrintEx), **RTL in-memory IStream (16): RtlInitMemoryStream + Read/Seek/Stat/AddRef/Release/QueryInterface/CopyTo (and the read-only E_NOTIMPL methods), a faithful read-only memory stream**, **Keyed events (NtCreateKeyedEvent/NtOpenKeyedEvent/NtReleaseKeyedEvent/NtWaitForKeyedEvent, + Zw aliases): faithful user-mode rendezvous on W2K primitives**, **NtSuspendProcess / NtResumeProcess (+Zw aliases), forwarded by the augmented ntdll** (Windows XP's services: PROCESS_SUSPEND_RESUME checked on the handle, STATUS_PROCESS_IS_TERMINATING for an ending process, every thread suspended or resumed and its own result ignored; Chrome 49's crash handler suspends a crashed process with them; `exntdll_suspendprocess.c`, `test/suspendprocesstest.c`), **RTL AVL generic tables (10, incl. directory-style enumeration)**, **Vectored Exception Handling** (dispatcher hook), RtlCaptureContext/StackBackTrace, `_vsnwprintf` (the C runtime's string-stream contract, as XP's ntdll: exact fill, truncation, WEOF), **IPv4/IPv6 address⇄text: Windows XP's sixteen RtlIpv4/6StringToAddress and RtlIpv4/6AddressToString routines** (Windows XP SP3's code, held to XP's ntdll byte for byte in the CPU emulator; `exntdll_iptext.c`; the augmented ntdll forwards all sixteen by name), Rtl SList, UNICODE_STRING helpers, `_CIcos/_CIsin/_CIsqrt/_CIlog`, X65599 hash, RtlComputeCrc32, **small Rtl helpers (8): RtlMapSecurityErrorToNtStatus (SEC_E_→NTSTATUS table), RtlGetLastNtStatus & RtlGetFrame/RtlPushFrame/RtlPopFrame (TEB fields at +0x0BF4/+0x0FB0), RtlAddressInSectionTable (PE RVA→file offset via RtlImageRvaToSection), RtlGetNativeSystemInformation (=NtQuerySystemInformation on 32-bit), RtlDllShutdownInProgress** (TRUE from kernel32's LdrShutdownProcess on, as on XP), **token-open Ex (4): NtOpenProcessTokenEx / NtOpenThreadTokenEx (+Zw aliases)** (Windows XP's services as a user-mode caller meets them: HandleAttributes may hold OBJ_KERNEL_HANDLE and nothing else -- OBJ_INHERIT included, anything else is STATUS_INVALID_PARAMETER, checked first -- then Windows 2000's own service opens the token; forwarded by the augmented ntdll for Chromium's sandbox in Steam's web helper; `exntdll_tokenex.c`), **RTL growable buffers (2): RtlpEnsureBufferSize + RtlMultiAppendUnicodeStringBuffer** (the static-to-heap RTL_BUFFER grow primitive and the multi-source UNICODE_STRING concatenator built on it), **RtlComputePrivatizedDllName_U** (SxS ".local" DLL-redirection path builder: reads PEB ImagePathName, emits `<dir>\<base>[.DLL]` and `<image>.Local\<base>[.DLL]`), **ExNtdll's own NtQuerySystemInformation (+ZwQuerySystemInformation)** (SystemLogicalProcessorInformation 0x49 for kernel32's GetLogicalProcessorInformation; every other class passed to the machine's ntdll, whose export answers the NUMA classes 55 / 60 through ExNtos.sys), **Windows XP's remote break-in: DbgUiIssueRemoteBreakin** (XP's code over Windows 2000's RtlCreateUserThread; kernel32's DebugBreakProcess calls it) **and the thread it starts, DbgUiRemoteBreakin** (code inside the augmented ntdll, a routine: it runs in another process, which may have no ExWrapper module), **RtlGetLastWin32Error, RtlSetLastWin32Error, RtlRestoreLastWin32Error** (kernel32's RestoreLastError forwards to the last), **Nt/ZwQuerySystemEnvironmentValueEx, Nt/ZwSetSystemEnvironmentValueEx** (Windows XP's x86 kernel's answer, STATUS_NOT_IMPLEMENTED: no EFI firmware variables on an x86 machine), **SxS activation-context Rtl* family (11): RtlCreateActivationContext, Rtl{AddRef,Release,Zombify,Activate,Deactivate}ActivationContext, RtlGetActiveActivationContext, RtlIsActivationContextActive, RtlQueryInformationActivationContext, RtlFindActivationContextSection{String,Guid}** (the ntdll activation-context engine XP owns and kernel32 wraps: object lifetime with the XP notification contract, a per-thread activation stack, and section lookups; exsxs.c's kernel32 Act* API delegates here), **every module's own activation context, as Windows XP's loader keeps it in the module's loader entry** (`exntdll_sxsmodule.c`: **LdrSetDllManifestProber**, through which ExKernel gives the loader XP's manifest prober -- a DLL's RT_MANIFEST resource 2 --, and the context active when LoadLibrary mapped a module without one; RtlQueryInformationActivationContext's IS_HMODULE / IS_ADDRESS forms read it, with XP's flags, errors and reference rule: Office 2010's isolation-aware mso.dll asks for its own that way; DEFERRED_LOWLEVEL.md B44); and, as code inside the augmented ntdll itself (a routine, `tools/sysdll_routines.py`, not a forwarder: ntdll is in every process, native ones included), **NtWaitForMultipleObjects / ZwWaitForMultipleObjects answering a satisfied wait for all objects as Windows XP's kernel does** (WAIT_OBJECT_0 / WAIT_ABANDONED_0 -- Windows 2000's kernel adds the index of the object signalled last once the waiter blocked; ntdll's own exports rerouted, names and ordinals kept; kernel32's WaitForMultipleObjects(Ex), user32's MsgWaitForMultipleObjects(Ex) and ole32's CoWaitForMultipleHandles reach it; `test/waitalltest.c`), **Windows XP SP2's pointer encoding exported by the augmented ntdll: RtlEncodePointer, RtlDecodePointer, RtlEncodeSystemPointer, RtlDecodeSystemPointer** -- the System forms over the machine's cookie, SharedUserData->Cookie, which ExNtos.sys sets as XP SP2's and Vista's kernels set it, so a value encoded in one process decodes in another (DEFERRED_LOWLEVEL.md A17), **RtlUnhandledExceptionFilter / RtlUnhandledExceptionFilter2, exported by the augmented ntdll** (`exntdll_unhandled.c`: Windows XP's filter for its system components' own __except blocks -- the exception described to a present debugger word for word as XP describes it, EXCEPTION_CONTINUE_EXECUTION for a critical-section timeout, a /GS failure handed to kernel32's UnhandledExceptionFilter; Windows XP's Text Services Framework, msctf.dll, imports it), **NtCompareTokens / ZwCompareTokens, exported by the augmented ntdll** (`exntdll_comparetokens.c`: Windows XP's kernel service's rules -- users, restricting SIDs, groups and privileges compared as XP's SepCompareSidAndAttributeArrays / SepComparePrivilegeAndAttributeArrays compare them, XP's statuses -- over Windows 2000's NtQueryInformationToken; advapi32's Safer token computation uses it; DEFERRED_LOWLEVEL.md B29), **NtTraceEvent / ZwTraceEvent** (`exntdll_trace.c`: one event from a program into a trace session's buffers, classic or a message of WPP software tracing, through ExNtos.sys; DEFERRED_LOWLEVEL.md A24, B5), **RtlNtPathNameToDosPathName and RtlpEnsureBufferSize** (`exntdll_ntpath.c`, `exntdll_strbuf.c`: the name programs write, made of the kernel's; Windows' installer of optional components, msoobci.dll; B60) and **LdrEnumerateLoadedModules** (`exntdll_loadedmodules.c`: a walk over a program's modules under the loader lock; B58), **LdrAddRefDll** (`exntdll_addrefdll.c`: one more user of a DLL, counted as Windows 2000's loader counts, or the DLL for good; B64), **NtUnloadKeyEx / ZwUnloadKeyEx** (`exntdll_unloadkey.c`: a registry hive goes when its last key is closed, and an event says so; the work is done in ExNtos.sys; B65), and Windows XP's **boot status file** (`exntdll_bootstatus.c`: RtlLockBootStatusData, RtlGetSetBootStatusData, RtlUnlockBootStatusData, RtlCreateBootStatusDataFile), **RtlIsThreadWithinLoaderCallout and RtlDllShutdownInProgress** (`exntdll_loadercallout.c`), **RtlNtStatusToDosErrorNoTeb** (`exntdll_statuserror.c`) (B66; `test/xpbasefunctionstest.c`) |
| ExNtos   | the kernel (`ExNtos.sys`, a boot-start driver) | -- | **ExWrapper's kernel-mode part: what Windows XP's kernel does for every program that no user-mode code can do in its place** -- **Windows XP's fast system calls** (`exntos_fastcall.c`: every processor's SYSENTER registers loaded with Windows XP's KiFastCallEntry built on Windows 2000's own KiSystemService -- the frame an `int 2Eh` leaves, Windows 2000's `iretd` exit --, XP's single-step case through a debug-trap filter, its virtual-8086 case, the registers reloaded after a sleep state by a #GP filter and the PowerState callback, and SharedUserData->SystemCall / SystemCallReturn pointed at the augmented ntdll's KiFastSystemCall / KiFastSystemCallRet, Windows XP's block byte for byte; set up when smss is created, kept until the restart; `test/fastcalltest.c`, every check as on XP SP3, on one processor and on two -- the machine switched to "ACPI Multiprocessor PC" in Device Manager, ExWrapper's setup run again); **the processor feature SSE2** (KUSER_SHARED_DATA.ProcessorFeatures[PF_XMMI64_INSTRUCTIONS_AVAILABLE], which Windows 2000's kernel never sets: set by Windows XP's KiInitializeKernel rule, CR4.OSFXSR and CPUID's FXSR and SSE2 on every active processor, before the first program starts; put back when the driver is stopped; `test/procfeaturetest.c`); **Windows XP's NtQuerySystemInformation answers that need the kernel**, through its device `\Device\ExNtos` and ntdll's rerouted NtQuerySystemInformation: **SystemProcessInformation as XP gives it** (class 5: given a buffer too small, XP reports the size the answer needs, Windows 2000 reports 0 -- Chrome 49's crash handler sizes its buffer from it and wrote no dump; and **every image name whole**, as the file system names the image file -- Windows 2000 keeps the first 15 characters, each cut to its low byte, so long names lose their end and names in Cyrillic, Greek, Chinese or Japanese come out unreadable in Task Manager and Toolhelp32's szExeFile; each name worked out once per process and kept, as XP keeps it), **SystemExtendedProcessInformation** (class 57: each thread's kernel stack and Win32 start address, each process's page directory) and **SystemExtendedHandleInformation** (class 64: every handle with full-width process ids and handle values -- the dump's handle list), **SystemNumaProcessorMap and SystemNumaAvailableMemory** (classes 55 and 60, as Windows XP's kernel answers them for the one node of the machine: its active processors and its free memory, XP's size and probe rules -- Windows XP's kernel32 NUMA functions read them; `exntos_numa.c`), and, through ntdll's rerouted NtQueryInformationProcess, **Windows XP's ProcessImageFileName** (class 27: a process's whole image file name, `\Device\HarddiskVolume1\...`, with XP's access, size and probe rules -- psapi's GetProcessImageFileNameW / A, which Mypal imports, are XP's over it), all built from Windows 2000's own process list, image sections and handle tables (`test/extprocinfotest.c`, `test/procnametest.c`, `test/procimagetest.c`, `test/exthandletest.c`); and **SharedUserData->Cookie**, the machine-wide cookie of ntdll's RtlEncodeSystemPointer, set at system start as Windows XP SP2's and Vista's kernels set it (`exntos_cookie.c`; DEFERRED_LOWLEVEL.md A17); **Windows XP's kernel exports for drivers built for Windows XP** (`exntos_exports.c`: the kernel's, the HAL's and the kernel-streaming library's export directories rebuilt in memory, each inside its module's own image as on every Windows -- a driver that reads these tables itself, as VirtualBox's Guest Additions do, believes no other (`exntos_exporttable.c`, DEFERRED_LOWLEVEL.md B55) --, with 106 names -- the 25 Windows XP's http.sys imports (push locks, in-stack queued spin locks, KeFlushQueuedDpcs, the kernel-mode WMI consumer through ExSvcHost's WMI bridge, the IPv4 / IPv6 text routines, ...) and the 76 more Kaspersky Anti-Virus 2019's Windows XP drivers import: the AVL generic tables, run-down protection, RtlGetVersion, RtlRandomEx, RtlHashUnicodeString, _vsnwprintf, the process and thread accessors and notify removal, ObCloseHandle / ObSetHandleAttributes, ZwQueryInformationThread, PsGetContextThread / PsSetContextThread (XP's special-APC routine over Windows 2000's own context conversion), MmProtectMdlSystemAddress, MmAdvanceMdl, MmPrefetchPages, the cancel-safe IRP queues, **the registry callbacks** (CmRegisterCallback / CmUnRegisterCallback, notified where XP notifies: the registry services, the key type's parse and delete routines) and ks.sys's KsGetObjectFromFileObject (added to ks.sys's table as the kernel loads it) -- and the 5 of **Windows XP's filtered debug print** Adobe Drive CS4's ADFS.SYS imports (DbgPrintEx, vDbgPrintEx, vDbgPrintExWithPrefix, DbgQueryDebugFilterState, DbgSetDebugFilterState: XP's filter, prefix, 512-byte buffer and overflow rule, the text out through Windows 2000's own DbgPrint; `exntos_dbgprint.c`, DEFERRED_LOWLEVEL.md A29) -- each Windows XP SP3's code or behaviour; `test/xpkexportstest.c`, the same 196 answers as XP SP3, kernel-mode and user-mode registry operations included; DEFERRED_LOWLEVEL.md A19, A21); **every name BlackWingCat's extended kernel adds to Windows 2000, each written from Windows XP SP3's own code** (only his list of names was used: the kernel's partition routines through Windows 2000's HAL dispatch table, IoSetCompletionRoutineEx, IoFreeErrorLogEntry, IoQueryFileDosDeviceName, Windows XP's deferred and non-cancelable StartIo -- `exntos_startio.c`, bound for drivers built for XP --, the bug check reason callbacks, CcMdlWriteAbort, the processor's counts, the job-object and token services, SeFilterToken, ObSetSecurityObjectByPointer, ...; and **the driver libraries' names**, published in ndis.sys, scsiport.sys and videoprt.sys as each is loaded: NDIS 5.1's five over Windows 2000's NDIS 5.0 structures read from its own code (`exntos_ndis.c`), the video port's services, its DMA transfers and its PCI device search (`exntos_videoprt.c`), scsiport's PortNotification and ScsiPortQuerySystemTime; `test/xpkexportstest2_driver.c`, XPKTEST.EXE's second driver; **hidclass.sys's HidNotifyPresence, DllInitialize and DllUnload** (`exntos_hidclass.c`: a HID device's collections leave and come back while handles to them are open; `test/xphidpresencetest.c`); **Windows XP's DualView, VideoPortCreateSecondaryDisplay** (`exntos_dualview.c`: a second display of one adapter, a device object with its own key, modes and requests; `exntos_displaychange.c`: win32k.sys's side, two of its imports bound in memory -- the displays of such an adapter told, turned off and set up anew together, in Windows XP's order, and put back when a change fails; `test/xpdualviewtest.c`, 273 of 273 and 638 changes of the desktop under stress); DEFERRED_LOWLEVEL.md A31); **the boot drivers built for Windows XP that the OS loader leaves out** -- it binds them against the kernel's file -- started once the boot volume is there, their boot-driver reinitialization routines run as the kernel runs them (`exntos_bootdrivers.c`; `test/xpbootdrivertest.c`; DEFERRED_LOWLEVEL.md A22); **Windows XP's contract for a WMI provider that registers a callback**, for the drivers built for Windows XP (`exntos_wmiprovider.c`: every driver with WPP software tracing registers its provider block with WMIREG_FLAG_CALLBACK, and Windows XP calls the routine in the block's first field with six arguments where Windows 2000 runs the block itself as the routine -- Kaspersky's klhk.sys stopped Windows 2000 with 0x50 at its block's address; such drivers' import of IoWMIRegistrationControl is bound to one that gives each block a stub Windows 2000 calls as a callback and that calls the block's routine as Windows XP does, every later action on the block passed on with the stub, and a deregistration returning only once the calls already in the driver have returned, as Windows XP's waits; `test/xpwmiprovidertest.c`, 5 of 5 on XP SP3 and on Windows 2000; DEFERRED_LOWLEVEL.md A23); **Windows XP's event tracing in the kernel** (`exntos_trace.c`, `include/extrace.h`: WmiTraceMessage(Va), WmiQueryTraceInformation, NtTraceEvent, the sessions a driver starts, asks, updates, flushes and stops, over Windows 2000's own sessions and buffers, which it finds from IoWMIWriteEvent's code -- the message events of WPP software tracing byte for byte as Windows XP lays them out, the process in every classic event, a flush, which Windows 2000's logger lacks; user mode's events by fast I/O; `test/xptracetest.c`, DEFERRED_LOWLEVEL.md A24) **and the rest of its WMI routines for drivers** (`exntos_wmiquery.c`: one instance asked, set or called, several blocks at once, the name of a device's instance; A19); **Windows XP's rules for a Plug and Play driver built for Windows XP that the service control manager starts before any device uses it, and stops** (`exntos_driverload.c`: it stays loaded, as on Windows XP, where Windows 2000's IopLoadDriver unloaded it again for want of a device node -- IopStartDriverDevices' STATUS_PLUGPLAY_NO_DEVICE, ERROR_SERVICE_DISABLED for Kaspersky's klif; the kernel's call found by its code and pointed at a routine that keeps Windows 2000's device start --, and NtUnloadDriver refuses to stop it, STATUS_INVALID_DEVICE_REQUEST -- ControlService: ERROR_INVALID_SERVICE_CONTROL -- as Windows XP's does; `test/xppnpdrivertest.c`; DEFERRED_LOWLEVEL.md A25); **Windows XP's information classes for the kernel's own callers** (`exntos_queryservices.c`: NtQuerySystemInformation 55 / 57 / 60 / 64 and NtQueryInformationProcess 27 answered from the kernel's service table for drivers' Zw calls too -- Kaspersky's klflt learns the running processes from class 57, klif reads image names with class 27; A27); **a vendor's own Windows 2000 settings for its driver built for Windows XP, in place before its DriverEntry** (`exntos_drivercompat.c`, from the load-image notification: Kaspersky's klif gets its SkipOsVersionChecks = 1 and SysPatch = 0 -- its own configuration without system service interception, the one its code accepts on Windows 2000; with its installer's SysPatch = 1 klif fails its start and corrupts the nonpaged pool; `test/xpdrvsettingstest.c`; DEFERRED_LOWLEVEL.md A26); **Windows XP's memory condition events** (`exntos_memevents.c`: `\KernelObjects\LowMemoryCondition` / `HighMemoryCondition` with XP's security, thresholds and rule, which http.sys opens at start; DEFERRED_LOWLEVEL.md A20); **Windows XP's debug-print filter** (`exntos_debugfilter.c`: the kernel's table of 95 component masks and the WIN2000 mask, read at start from `Session Manager\Debug Print Filter` by XP's value names; NtQueryDebugFilterState / NtSetDebugFilterState answered as XP's kernel answers them -- SeDebugPrivilege checked for a change, STATUS_INVALID_PARAMETER_1 past the table; DEFERRED_LOWLEVEL.md E3); **Windows XP's rule that a process's activation contexts come before the Known DLLs** (`exntos_knowndlls.c`: NtOpenSection's service entry pointed at the rule, so a section opened relative to \\KnownDlls under a name the process's creator named -- ExKernel, inside CreateProcess, for the Known DLLs the new process's activation contexts redirect, IOCTL_EXNTOS_SET_KNOWN_DLL_REDIRECTIONS -- is "not found" for that process alone, and its loader maps the assembly's file: Common Controls 6.0 for every program whose manifest asks for it; DEFERRED_LOWLEVEL.md A30, `test/knowndlltest.c`); **the mice's own records for Windows XP's raw input** (`exntos_pointer.c`, `include/expointer.h`: when the first program registers the raw mouse, a filter device on top of every mouse's class driver copies what win32k reads there -- Windows 2000's win32k tells user mode only where the cursor goes, in whole pixels --; nothing is attached before; DEFERRED_LOWLEVEL.md "The mice's own records", `test/rawpointertest.c`); **Windows XP's quick search for IDE drives** (`exntos_idesearch.c`: Windows 2000's atapi.sys waits about five seconds per channel, at every start, for a second drive that is not there; Windows XP's remembers that nothing was there and waits one -- ExNtos gives Windows 2000's driver these rules in memory, through seven entries of its import address table, before it runs; a start is seconds faster on nearly every machine with IDE drives; DEFERRED_LOWLEVEL.md A32, `test/idesearchtest.c`); **Windows XP's device control codes for Windows 2000's own drivers** (`exntos_ctlcodes.c` and the files it names: a disk's size, geometry, partition and layout in the form that knows GUID partitions, empty tables, hot plug, a volume's length, every path a volume is reached under, the CD-ROM drive's configuration, speed, exclusive access and AACS codes, the ATA pass-through with 48-bit commands and DMA, the ports of USB hubs, a change notification of the IP driver withdrawn, memory encrypted by the security driver, the brightness of a notebook's panel (`\\.\LCD`, `exntos_brightness.c`) -- answered in memory, in front of disk.sys, partmgr.sys, ftdisk.sys, cdrom.sys, sfloppy.sys, mountmgr.sys, atapi.sys, usbhub.sys, tcpip.sys and ksecdd.sys, from what these drivers know -- and the kernel's six partition-table routines behind them, `exntos_partitionex.c`; DEFERRED_LOWLEVEL.md A33, `test/xpcontrolcodestest.c`); **what Microsoft's driver frameworks need of Windows XP's kernel** (`exntos_xpversion.c`: RtlVerifyVersionInfo and VerSetConditionMask, answered as Windows XP SP3 for a driver that imports them; `exntos_seexports.c`: Windows XP's five members more of SeExports, Local Service and Network Service among them; `exntos_usbtransfer.c`: USB transfers of any length, carried out in pieces of 64 KB as Windows XP does, in front of Windows 2000's USB 1.1 drivers; `exntos_devicerestart.c`: a device whose driver has reported a failure can be started again; DEFERRED_LOWLEVEL.md A35, `test/devicerestarttest.c`); **USB devices that say themselves which driver they are for** -- media players and telephones (MTP), and every other that has Microsoft's descriptors (`exntos_usbmsdescriptors.c`: asked as Windows XP's hub driver asks, their identifiers USB\MS_COMP_... and their settings; DEFERRED_LOWLEVEL.md A36, `test/usbmsdescriptorstest.c`) |
| ExComctl | comctl32 | 27 | **Forwarders to Windows 2000's own comctl32** -- DPA/DSA containers, Str_SetPtrW, window subclassing (SetWindowSubclass, GetWindowSubclass, RemoveWindowSubclass, DefSubclassProc), MRU lists (CreateMRUListW/AddMRUStringW/EnumMRUListW/FreeMRUList), by the ordinals comctl32 has always exported them under. Windows 2000's comctl32 5.81 has every one of these functions; what Windows XP's comctl32 5.82 adds is their NAMES (SetWindowSubclass is ordinal 410 on both), and the augmented comctl32 now exports those 25 names itself, pointing at its own code, as XP's does (`tools/augment_sysrepl_office.py` ORDINAL_NAMES; `test/xpnamestest.c` gives the same answers on XP and on Windows 2000). Office 2010's MSO.DLL subclasses its windows through GetProcAddress(comctl32, "SetWindowSubclass"), which found nothing before. ExComctl's earlier implementations of the same functions -- written on the belief that Windows 2000's comctl32 lacked them -- are gone: one implementation per process. In a program that has both libraries of common controls, Windows 2000's own and version 6.0, it makes **one image list good for both**, as on Windows XP (`excomctl_list*.c`: the handle of a list is an IImageList object for the one and its structure for the other; Office 2010's toolbar in Explorer kept the processor busy for ever without it; `test/imageliststest.c`, DEFERRED_LOWLEVEL.md B58) |
| ExShell  | shell32  | 48 | ITEMIDLIST (PIDL) manipulation, **ILCreateFromPath[A/W]**, **ILLoadFromStream/ILSaveToStream**, **OpenRegStream** (name exports routed to W2K's own code at stable ordinals), shell task allocator, IsUserAnAdmin, Win32DeleteFile, SHCreateDirectory, **SHTestTokenMembership** (Windows XP's; exported by the augmented shell32 by name), PathIsExe, IsNetDrive, IsLFNDrive, **SHCLSIDFromString** (strict brace-GUID parse → S_OK / CO_E_CLASSSTRING), **XP Shell Item: SHCreateShellItem** (IShellItem with every XP bind handler, IPersistIDList, IParentAndItem, IEnumShellItems), **SHCreateFileExtractIconW** (shell32 ordinal 743 on XP), **SHGetFolderPathAndSubDirW**, **SHSetLocalizedName** (Windows XP's code: the localized name stored in desktop.ini -- hidden, system, the folder made a system folder --, the per-user name when the name does not load, XP's rename when the index is 0; Adobe Creative Suite 4's setup looks it up by name; `exshell_localizedname.c`, `test/xplocalizednametest.c`: the same 18 answers as Windows XP SP3). The augmented shell32 also gives **111 of Windows 2000's own ordinal-only functions Windows XP's names** -- IsUserAnAdmin, the ILxxx ID-list functions, SHAlloc/SHFree, SHChangeNotifyRegister/Deregister, Shell_GetImageLists, PickIconDlg, RestartDialog, SHCreateDirectory, ShellMessageBoxA/W, the shared memory, ... -- each checked to be the same function on both systems (the same ordinal, Windows 2000 SP4's own symbols naming it, the same argument bytes), so programs written for XP that import them by name start; this module's versions of those are no longer forwarded. **Windows XP's SFGAO_STREAM** (`exshell_attributes.c`): the augmented shell32 repoints **SHGetDesktopFolder and SHBindToParent** here (originals at aliases 1100 / 1101), and before the first folder is handed out the GetAttributesOf method of the desktop's, My Computer's, the file system's and My Documents' folder classes answers as Windows XP: a folder is not a stream -- Windows 2000 sets bit 0x00400000, its SFGAO_CANMONIKER, on folders too, and Adobe's ZFile took every folder for a file (Bridge CS4 stopped at startup); Windows 2000's own components keep their answer; `test/shellattrtest.c`. Windows XP's functions 747, 748 and 750, **SHLimitInputEdit, SHLimitInputCombo** (an edit control for a name takes only what may be in one: `exshell_limitinput.c`) and **SHGetAttributesFromDataObject** (what can be done with the items in a data object: `exshell_dataobject.c`), which the shell extensions of Windows Media Player 10 and 11 import (`test/shellitemstest.c`, DEFERRED_LOWLEVEL.md B60). **Windows XP's delegate folders: shell extensions whose items stand among those of My Computer, the desktop, My Network Places and the Control Panel** (`exshell_delegatefolders.c`: a portable media player in My Computer, with names, menus, columns and copying as the extension answers; `exshell_devicewatch.c`: My Computer is shown anew when such a device has come or gone), `test/delegatefoldertest.c`, B61. **A program that is running can refuse AutoPlay** (`exshell_autoplay.c`: SHCreateQueryCancelAutoPlayMoniker, and Explorer asks the running objects), `test/autoplaytest.c`, B71 |
| ExMsi | msi (Windows Installer 4.5) | 3 | **A package is told the Windows its program sees, so choosing the program is enough** -- Windows Installer's service installs for a program and follows it: the version comes from the process that called (ExRpcrt4), and reaches the package's properties VersionNT, WindowsBuild and ServicePackLevel the way Windows XP mends a package, by a transform of the compatibility database; what the installation starts gets it as a compatibility layer. A product keeps the Windows it was installed for when it is repaired, changed or removed. A package that nobody has chosen a Windows for and that refuses Windows 2000 is recognised by its launch conditions (`exmsi_following.c`, `exmsi_compatibility.c`, `exmsi_transform.c`, `exmsi_process.c`, `exmsi_analysis.c`, `exmsi_condition.c`; four imports of msi.dll in memory, its file is not touched; `test/packageversiontest.c`; DEFERRED_LOWLEVEL.md B53). Also two functions of Windows Installer 3.0 for machines without 4.5 |
| ExSetup  | setupapi | 25 | Windows XP SP3's setupapi code: **pSetupVerifyCatalogFile / pSetupInstallCatalog** (driver catalogs, obeying setupapi's global flags), **pSetupGetRealSystemTime** (the driver-signing policy channel), pSetupModifyGlobalFlags / pSetupSetGlobalFlags (embedded bits pinned), **Setup{Get,Set}NonInteractiveMode** on Windows 2000 setupapi's own flag, pSetupIsUserAdmin (access check), **SetupUninstallOEMInfW / A** (an OEM INF, its .pnf and its catalog removed unless a device uses it) and **SetupVerifyInfFileW / A** (an INF verified against its catalogs under the driver-signing policy, with the catalog and the signer given back -- Windows XP's VerifyDeviceInfFile and _VerifyFile ported over wintrust, never the file's own signature; the A form answers as Windows XP SP3's does; Kaspersky Anti-Virus 2019's driver installer; DEFERRED_LOWLEVEL.md B32), and setupapi's own **SetupInstallFromInfSectionW / A** repointed here for Windows XP's flags (SPINST_ALL as Windows XP's headers define it, 0x3FF, and SPINST_COPYINF, which Windows 2000 refuses with ERROR_INVALID_FLAGS: the section installed in Windows XP's order through Windows 2000's original, with Windows XP's CopyINF step -- the INFs a section names copied into the INF folder; Kaspersky's klif.inf; DEFERRED_LOWLEVEL.md B34), **the modules a section registers and unregisters, by Windows XP's rules** (`exsetup_registration.c`: one that fails does not end the section, and a callback that asks for it is told of each, SPINST_REGISTERCALLBACKAWARE; `test/infregistertest.c`), **the models section of an INF that Windows XP would read** (`exsetup_infmodels.c`, `exsetup_infview.c`: most INFs written since Windows XP have their devices in `[Models.NTx86]` alone, where Windows 2000 does not look; setupapi gets a view of the INF, text or compiled, that leads it there, the file untouched -- behind SetupDiBuildDriverInfoList and the four functions that build such a list themselves) and **SetupDiGetActualSectionToInstallExW / A** (`exsetup_actualsection.c`; both DEFERRED_LOWLEVEL.md B56, `test/drivermodelstest.c`). The 34 functions Windows XP only renamed (`pSetupStringTable*`, `pSetupMalloc`, `pSetupGetFileTitle`, ...) are Windows 2000's own setupapi functions under a second name. Beside them stands **the co-installer for the device class Computer** (`exsetup_computertype.c`): Windows calls it when the computer type is changed in Device Manager, and ExWrapper's setup extends the system DLLs Windows has just put there (DEFERRED_LOWLEVEL.md B18) |
| ExTrust | wintrust | 5 | **Windows XP's catalog removal** -- **CryptCATAdminRemoveCatalog** (XP's rules over Windows 2000's own catalog store: the hash index rewritten without the catalog, the file deleted -- or set aside and deleted at the restart when in use --, a NULL name RPC_X_NULL_REF_POINTER) and **CryptCATAdminResolveCatalogPath** (XP's checks and MAX_PATH bound), exported by the augmented wintrust; **CryptCATAdminEnumCatalogFromHash** repointed (original at alias ordinal 1100) to XP's rule of passing by a catalog whose file is gone. Windows XP's package installer (update.exe, the Windows Imaging Component of .NET 3.0 / 4.0) removes the catalog of its INF with it (`modules/extrust/`, `test/catremovetest.c`, the same 25 answers as XP SP3; DEFERRED_LOWLEVEL.md B23). **The policy for drivers, DriverFinalPolicy,** and CryptCATAdminAddCatalog repointed (aliases 1101, 1102): a package signed for the Windows its setup program was given is good there (`extrust_driverpolicy.c`), and afterwards for Windows File Protection and Plug and Play, too, because the version is kept with the catalog (`extrust_catalogversion.c`); signature, chain and hashes are checked as before (`test/driverpolicytest.c`, DEFERRED_LOWLEVEL.md B60) |
| ExRpcrt4 | rpcrt4 | 13 | Office's and Windows Installer 4.5's XP rpcrt4 names (I_RpcExceptionFilter, I_RpcBindingInqLocalClientPID, RpcServerInqCallAttributesW and, Windows XP's wrapper of it, **RpcServerInqCallAttributesA** -- a server asks who calls it: level, service, null session and the names with their lengths as Windows XP tells them (`exrpcrt4_callattributes.c`, `test/rpccallertest.c`); the user-mode driver framework 1.0 that drives portable media players, Kaspersky Anti-Virus 2019's prremote.dll --, the extended error enumeration) and **RpcServerUnregisterIfEx** (Windows XP's: the interface unregistered, then its strict context handles destroyed on every connection-oriented and local association of Windows 2000's own runtime -- run down when asked, a handle a call holds when the call lets it go; the .NET Framework's WPF imports it: milcore.dll 3.0, WPFFontCache 4.0; `exrpcrt4_unregister.c`, `test/rpcunregistertest.c`; DEFERRED_LOWLEVEL.md B24), and for ExMsi the process whose call the service is answering (`ExRpcrt4CallingProcess`) |
| ExShlwap | shlwapi  | 27 | **SHRegGetValueW/A** (Windows XP SP3's own algorithm, reverse engineered and held to XP's shlwapi.dll by an emulator test of 100,000+ cases: the terminator(s) a string lacks, REG_EXPAND_SZ expansion only into a buffer that holds the unexpanded value, the SRRF_RT_* / SRRF_RM_* restrictions, SRRF_ZEROONFAILURE -- `exshlwap_regget.c`), **SHCreateStreamOnFileEx** (full file IStream reimplementation), **StrRetToBSTR**, **SHCreateThreadRef/SHReleaseThreadRef**, StrCmp*/StrToInt64Ex/StrCmpLogicalW, SHLoadIndirectString (with Internet Explorer 6 SP1 twelve of them are Internet Explorer's own, which the augmenter keeps). The cross-process shared memory (SHAllocShared/SHLockShared/SHUnlockShared/SHFreeShared), StrCmpC\*, IsCharSpaceW and GetAcceptLanguagesA/W are no longer served here: every shlwapi.dll ExWrapper augments has them at Windows XP's ordinals, and the augmented shlwapi gives those genuine functions XP's names (this module's versions lacked Windows' block header, so a block from Explorer was read from the wrong place; they stay exported only for the restart that completes an upgrade) |
| ExMsvcrt | msvcrt   | 93 | **exported by the augmented msvcrt.dll for every program** (MinGW and MinGW-w64 programs above all: their stdio reaches stdin/stdout/stderr through `__iob_func`, so on Windows 2000 they did not start): the seven locale/stdio accessors below, **`_strtoi64`/`_strtoui64`** (Windows XP's `_strtoxq`: the locale's character classes, ERANGE and the clamped value), the **`_aligned_malloc` family** (XP's block layout on the C runtime's own heap, EINVAL for a bad alignment or offset) and **`_vscprintf/_vscwprintf/_scprintf/_scwprintf`** (the length the C runtime's own printf engine produces, so a buffer sized by them always fits); **`_wcstoi64`/`_wcstoui64`** (Windows XP's `_wcstoxq`, with the decimal digits of every script XP's `_wchartodigit` knows -- Arabic-Indic, Devanagari, Thai, fullwidth, ...) and **`_wtof`** (XP's: wcstombs and atof), which Office's licensing service imports, **`_wcserror`/`__wcserror`** and **`_resetstkoflw`** (XP's); **the third round, Windows XP SP3's own msvcrt code, exported by the augmented msvcrt.dll** (DEFERRED_LOWLEVEL.md E3): **`_snscanf`/`_snwscanf`/`_cwscanf`** (Windows XP's formatted-input engines `_input` / `_winput` and the console's, ported -- every conversion, width, scanset, `%n`, the floating-point fields through Windows 2000 msvcrt's own `_atodbl`, and XP's own edge cases, such as the wide engine never answering EOF; `exmsvcrt_input.c`, held to XP's msvcrt in the CPU emulator), **the wide console functions `_putwch`/`_cputws`/`_cwprintf`/`_getwch`/`_getwche`/`_ungetwch`/`_cgetws`** (XP's: CONIN$ / CONOUT$ opened once, raw-mode key reading with XP's extended-key tables, the console lock -- the console's code page on Windows 95-style consoles), **`__crtCompareStringW`/`__crtGetStringTypeW`/`__crtLCMapStringW`** (XP's NLS wrappers: the wide-or-narrow probe, the locale's ANSI code page, XP's count rules); the seven accessors `__iob_func`/`__pctype_func`/`___mb_cur_max_func`/`___lc_codepage_func`/`___lc_handle_func`/`___setlc_active_func`/`___unguarded_readlc_active_add_func` (forwarded to W2K msvcrt's own data exports); **Windows XP's SSE2 math routines** (`exmsvcrt_sse2math.c` / `.S`, DEFERRED_LOWLEVEL.md E4): **`_set_SSE2_enable`** (XP's: CPUID and an SSE2 instruction decide, the new setting answered) and the dispatchers of **ceil, floor, modf, atan, exp, log, log10, pow and _CIatan / _CIexp / _CIlog / _CIlog10 / _CIpow**, repointed here by the augmented msvcrt.dll -- Windows XP's SSE2 routine, instruction for instruction, once the routines are on and MXCSR and the x87 control word mask every exception, Windows 2000's own x87 routine otherwise -- with XP's __libm_error_support (errno, the program's _matherr, recorded from **`__setusermatherr`**, which is handed on); held to XP's msvcrt in the CPU emulator (`test/host/exmsvcrt_sse2math_hosttest.py`) and on the target by `test/sse2mathtest.c`; **Windows Vista's (7.0.6002) functions for programs built for Vista with the system C runtime** -- the Direct3D shader compiler d3dcompiler_47.dll (which browsers and Steam's web helper load), InkBall: the bounds-checked functions (`strnlen`, `memcpy_s`, `strcpy_s` / `wcscpy_s` / `strcat_s` / `wcscat_s` / `strncpy_s` / `wcsncpy_s` / `wcsncat_s`, `_wsplitpath_s`, `_wmakepath_s`, and the `sprintf_s` family with Vista's own secure printf engine) with `_invalid_parameter`, and `_ftol2` / `_ftol2_sse` / `_ftol2_sse_excpt` -- held to Vista's msvcrt in the CPU emulator (`test/host/exmsvcrt_vistacode_hosttest.py`); **the C++ exception handler of Visual C++ 2003/2005 code, `__CxxFrameHandler3` / `__CxxFrameHandler2`** (Vista SP2's frame.cpp over Windows 2000 msvcrt's own per-thread exception state, so a program's old and new frames share one current exception for "throw;"; the fields Vista added kept per thread by ExMsvcrt), **`_except_handler4_common` with `_local_unwind4` and `_seh_longjmp_unwind4`** (Vista's handler of Visual C++ 2005's EH4 frames, their cookies checked as Vista checks them), and what Windows XP adds to Windows 2000's C++ support (`__DestructExceptionObject`, `__uncaught_exception`, the managed catch helpers `__Cxx*`, the bad_cast / bad_typeid / exception constructors) -- `exmsvcrt_cxxeh.c` / `.S`, `exmsvcrt_eh4.c` / `.S`, `exmsvcrt_ehstate.c`; on the target `test/vistaehtest.c` (VISTAEHT: C++ code built for Vista, Visual C++ 2005's EH4 frames, exception specifications) |
| ExAdvapi | advapi32 | 213 | **MD4/MD5/SHA-1 (9): MD4Init/Update/Final, MD5Init/Update/Final, A_SHAInit/Update/Final, exported by the augmented advapi32** (Windows XP SP3's code: its context layouts, its update loop -- whole blocks straight from an aligned buffer, through the context's block from a misaligned one --, MD5Final and MD4Final clearing the block, A_SHAFinal starting the context again; held to XP's advapi32 byte for byte in the CPU emulator, `test/host/exadvapi_hash_hosttest.py`), **SystemFunction036 (RtlGenRandom)** via CryptoAPI, **RegSaveKeyExW / A, exported** (Windows XP's code, `exadvapi_savekey.c`: REG_STANDARD_FORMAT and REG_LATEST_FORMAT through Windows 2000's own RegSaveKey -- hive version 1.3, the newest Windows 2000 has -- and REG_NO_COMPRESSION and every other format through Windows XP's path: the file created, the merged class key refused, SeBackupPrivilege, the format, the master hive and the hive roots as XP's kernel places them), **IsTokenUntrusted** and the **CodeAuthz names** exported too, **Credential Manager (11): CredWriteW/A, CredReadW/A, CredEnumerateW/A, CredDeleteW/A, CredFree, CredRenameW/A** (DPAPI-encrypted per-user registry store), **Event Tracing control (8): QueryTraceW/A, StopTraceW/A, UpdateTraceW/A, FlushTraceW/A** (forward to W2K's own ControlTrace with the XP-era control codes, RE-confirmed QUERY=0/STOP=1/UPDATE=2/FLUSH=3), **credential marshaling (6): CredMarshal/CredUnmarshal/CredIsMarshaledCredentialW/A** (the `@@`-prefixed base64 codec, alphabet `A–Za–z0–9#-`), **Safer / Software Restriction Policy level objects (6): SaferCreateLevel/SaferCloseLevel/SaferGetLevelInformation plus the engine-internal CreateCodeAuthzLevel/CloseCodeAuthzLevel/GetInformationCodeAuthzLevelW twins** (lock-free level table; create/close/query scope and level ids, language-neutral; the three public Safer names are forwarded from the augmented advapi32 so Windows Installer 4.5 — which resolves them by name via GetProcAddress — reaches them), **SaferComputeTokenFromLevel / ComputeAccessTokenFromCodeAuthzLevel, exported by the augmented advapi32** (Windows XP's code, `exadvapi_safertoken.c`: the token each of Windows XP's five levels gives -- deny-only groups, DISABLE_MAX_PRIVILEGE, restricting SIDs, owner, the default DACL's added ACEs, the Safer flags -- with SAFER_TOKEN_NULL_IF_EQUAL, MAKE_INERT, COMPARE_ONLY and Safe Mode as on XP; Windows Installer 4.5 starts every EXE custom action with its token, so without it every EXE custom action failed with 1721; DEFERRED_LOWLEVEL.md B29, `test/safertokentest.c`), **GetTokenInformation (TokenSandBoxInert compatibility)** (behavioral redirect: forwards every Windows 2000-supported token class straight to the genuine routine and answers only the XP-era TokenSandBoxInert class — which W2K rejects with ERROR_INVALID_PARAMETER — with the W2K-correct value, since W2K has no Software Restriction Policy subsystem; this lets MSI 4.5's SRP trust check complete instead of aborting the install), **IsTokenUntrusted** (faithful self-access AccessCheck test, all on W2K security primitives), **the Credential Manager's internal helpers (4): CredpConvertCredential, CredpConvertTargetInfo, CredpEncodeCredential, CredpDecodeCredential** (undocumented XP exports Windows XP's credui.dll imports: one-block copies of a CREDENTIAL / CREDENTIAL_TARGET_INFORMATION with Unicode⇄ANSI conversion through ntdll's counted-string routines -- the system code page, double-byte systems included -- and the secret encrypted or decrypted in place with RtlEncrypt/DecryptMemory's cross-process option, 8-byte padded; Windows XP's exact block layout and its answers for caller memory that cannot be read, held to XP's own advapi32 on the target), **well-known SIDs (2): CreateWellKnownSid, IsWellKnownSid** (complete WELL_KNOWN_SID_TYPE table through the XP range, incl. the service accounts WinLocalServiceSid→S-1-5-19 and WinNetworkServiceSid→S-1-5-20; byte-for-byte identical to native, cross-checked), **service-account name resolution (5): LookupAccountNameW/A, LookupAccountSidW/A and LsaLookupSids, repointed by the augmented advapi32** (originals at aliases 1170..1174; `exadvapi_sid.c`: S-1-5-19/20 ↔ "LOCAL SERVICE" / "NETWORK SERVICE" and Windows XP's short names "LocalService" / "NetworkService", alone or after the authority, in the system's own spelling of "NT AUTHORITY" -- which W2K's own LSA cannot -- with XP's buffer sizes, measured on XP; every other account to Windows 2000's own. The RPC runtime resolves a server's account for mutual authentication with LookupAccountNameW, so WPF 4's font cache client, which names "LocalService", failed with 0x80070534 before; LsaLookupNames / LsaLookupSids merge Windows 2000's answer for a mixed batch; `test/acctnametest.c`), **ExRegisterServiceAccounts** (writes the XP ProfileList footprint so LocalService/NetworkService appear in the W2K registry: ProfileImagePath `%SystemDrive%\Documents and Settings\{LocalService,NetworkService}` as REG_EXPAND_SZ, measured from native XP, plus the account SID/Flags/State and profile directories; **the profiles as Windows XP's userenv makes and loads them** -- the folder's own DACL, Default User's system folders, the hive's security and the policy keys' (SetupNewHive, SecureUserKey), the per-user classes hive UsrClass.dat at HKEY_USERS\<SID>_Classes with Software\Classes linked to it -- so the account owns and writes its profile and has a Local AppData (WPF's font cache; `exadvapi_svcprofile.c`, `test/svcprofiletest.c`)), **service-account token factory (2): ExCreateServiceAccountToken, ExQueryServiceAccountTokenLayout** (the LSA-equivalent path that builds a LocalService/NetworkService primary token via NtCreateToken — user SID, the well-known service logon LUID 0x3e5/0x3e4, the Everyone/Users/SERVICE/Authenticated-Users/LOCAL/logon-SID group set and the XP privilege set, all from SIDs/LUIDs/privilege-names so it is language-independent; minting requires the account's LSA logon session and SeCreateTokenPrivilege, exactly as on real Windows, and the composition is independently inspectable), **LogonUser foundation (5): LogonUserW/A, LogonUserExW/A, ExIsServiceAccountNameW** (brings XP's service-account logon to W2K at the exact layer XP uses — recognizes LocalService/NetworkService by a privilege-free, locale-aware name match and logs them on passwordlessly through the ExW2kSvc LSA package, forwarding every other account to the real advapi32), **LogonUserExW / LogonUserExA, exported by the augmented advapi32** (Windows XP's LogonUserCommonW / L32pLogonUser: XP's provider and logon-type rules, one untrusted LSA connection, MSV1_0's interactive or network block, the profile buffer, the logon SID and the quota limits back to the caller -- Windows 2000's LSA serves the logon to TCB holders only; DEFERRED_LOWLEVEL.md B25, `test/logonuserextest.c`), **service-account host (5): ExServiceAccountHostEnumEntryW / LaunchAll / ServiceName, ExInstallServiceAccountHostW, ExUninstallServiceAccountHost** (the brains of the ExSvcHost.exe bridge service — reads the registry config of programs to run as LocalService/NetworkService and launches each via the package, plus the LocalSystem auto-start service install/uninstall; see ExSvcHost.exe below) ; **QueryTrace / StopTrace / UpdateTrace / FlushTrace (A and W)**, XP's shorthands for ControlTrace, now exported by the augmented advapi32 (Steam's steamservice.dll imports StopTraceA), **CreateServiceW / A, ChangeServiceConfigW / A and StartServiceW / A that start a service registered as "NT AUTHORITY\LocalService" or "NT AUTHORITY\NetworkService" at its first start** (repointed here, originals at ordinals 1163..1168: Windows 2000's service controller links a Net Logon dependency into such a service at its first start and keeps it, so the ".\" form is written before the controller can start the service; DEFERRED_LOWLEVEL.md B33), **SetServiceStatus / RegisterServiceCtrlHandlerExW / RegisterServiceCtrlHandlerExA with Windows XP's SERVICE_ACCEPT_SESSIONCHANGE** (the augmented advapi32 repoints the three here, originals at ordinals 1160..1162: Windows 2000's service controller refuses the bit, so AnyDesk's service never left SERVICE_START_PENDING; the status goes on without it, and a service that accepts it gets SERVICE_CONTROL_SESSIONCHANGE with XP's event codes, its HandlerEx calls serialised as XP's dispatcher serialises them -- `exadvapi_svcsession.c`, `test/svcsessiontest.c`), **the machine's sessions through wtsapi32 without a terminal server (4): WTSEnumerateSessionsW/A, WTSQuerySessionInformationW/A** (redirected by the augmented wtsapi32, Windows 2000's own kept at aliases 1100..1103 for other servers and Terminal Services: Windows 2000 Professional's winsta.dll refuses every WinStation call with ERROR_APP_WRONG_OS -- AnyDesk "Could not enumerate sessions (1151)" -- and here the console session gets Windows XP's answers to every class and refusal, its user and state from ExWinlogon's record -- `exadvapi_wtssession.c`, `test/wtssessiontest.c`), **the service controller serves programs while Windows is still starting the automatic services** (`exadvapi_servicestart.c`, in services.exe, called by ExCompat before the controller's own code runs: Windows 2000 and Windows XP let every StartService wait until the last automatic service has reported in -- half a minute where the network is slow to answer, and the network icon next to the clock, Explorer's, waited for it; here a request joins the automatic start, in the pause of the controller's own start loop, and what services announce to the Server service no longer holds the controller up; DEFERRED_LOWLEVEL.md "The service controller serves programs while Windows starts", `test/servicejointest.c`, `test/host/exadvapi_servicestart_hosttest.py`) **and tells WMI what happens to the services** (`exadvapi_serviceevents.c`, in services.exe as well: `MSFT_SCMEvent` and the 33 classes derived from it, as Windows XP's controller sends them -- a service is started, stopped or paused, and by whom; it runs, it does not start, it ends with an error, it dies; DEFERRED_LOWLEVEL.md A34, `test/xpwmiclassestest_services.c`, `test/host/exadvapi_serviceevents_hosttest.py`), **and nobody waits for a program that listens to WMI and does not answer** (`exadvapi_wmidelivery.c`, in services.exe as well: what a listener is told waits in a queue of its own, as in Windows XP's kernel; Windows 2000's WMI service calls each listener on the thread of whoever registers a trace provider -- Office's DLLs do as they are loaded -- and one hanging program had held up Explorer and every other; DEFERRED_LOWLEVEL.md B47, `test/traceendingtest.c`, `test/host/exadvapi_wmidelivery_hosttest.py`), **event tracing and the WMI client as in Windows XP** (`exadvapi_tracemessage.c`, `exadvapi_tracewriter.c`: TraceMessage(Va), TraceEvent and TraceEventInstance with the process and an event's own time; `exadvapi_etw.c`: ControlTrace with a flush, QueryAllTraces with room for 64 sessions; `exadvapi_tracestart.c`: StartTrace, EnableTrace and UpdateTrace -- a session's name belongs to one session, its file has the whole path, a provider is told only of sessions there are, and with EVENT_TRACE_FILE_MODE_NEWFILE a session writes one file after the other (`exadvapi_tracefiles.c` and ExSvcHost.exe); `exadvapi_traceevents.c`, `exadvapi_traceconsumer.c`, `exadvapi_tracecursor.c`: Windows XP's whole reader of trace files and live sessions -- OpenTrace, ProcessTrace, CloseTrace and the buffer and cursor functions -- because Windows 2000's stops at a message; `exadvapi_wmiclient.c`: WmiQueryAllDataMultiple, WmiQuerySingleInstanceMultiple, WmiReceiveNotifications, blocks opened for their events; the augmented advapi32 repoints the names Windows 2000 has, its own kept at the ordinals 1180..1196; `test/xptracetest.c`; DEFERRED_LOWLEVEL.md B5), **LsaLookupNames2, exported by the augmented advapi32** (Windows XP's: account names to whole SIDs; it asks the server of the policy with the newer procedure and an older server, Windows 2000's for one, with the older; .NET programs that see Windows XP translate names with it; `exadvapi_lookupnames.c`, `test/acctnametest.c`; DEFERRED_LOWLEVEL.md B9), **security descriptors as text, both ways as in Windows XP** (`exadvapi_sddl.c`: the accounts "LS" and "NS", the groups "RD" and "NO", the flags "AR" and "AI"; Windows 2000's security configuration engine keeps its own text; `test/sddltexttest.c`) and **Windows XP's service host** (`exadvapi_servicehost.c`, in svchost.exe behind StartServiceCtrlDispatcherW: a service DLL made for Windows XP's host gets the process's shared table with its stop callback, is unloaded when it says so, and a service that cannot run is reported with the reason; `test/servicehosttest.c`; both DEFERRED_LOWLEVEL.md B56), and **GetUserName for a thread whose client only lets himself be identified** (`exadvapi_username.c`; `exadvapi_securityclient.c`: secur32's connection to the LSA is made whoever the thread acts for that needs it first; `test/usernametest.c`; DEFERRED_LOWLEVEL.md B63); **Windows XP's rules for stored credentials** (`exadvapi_credname.c`, `exadvapi_credstore.c`: what a target may be called -- netapi32's CredpValidateTargetName --, credentials that end with the session, CredGetSessionTypes, CredProfileLoaded; `test/xpcredentialtest.c`; B67); **the software restriction policies** (`exadvapi_saferidentify.c`, `exadvapi_saferpolicy.c`, `exadvapi_saferevent.c`: SaferIdentifyLevel, SaferRecordEventLogEntry, the log file; `test/saferpolicytest.c`; B68); **idle tasks** (`exadvapi_idletask.c`: RegisterIdleTask, UnregisterIdleTask, ProcessIdleTasks, kept by ExSvcHost; `test/idletasktest.c`; B69); and winsta's **WinStationIsHelpAssistantSession and RemoteAssistancePrepareSystemRestore** (`exadvapi_helpassistant.c`; B72) |
| ExGdi    | gdi32    | 63 | **GdiGetBitmapBitsSize, exported by the augmented gdi32** (Windows XP SP3's code: core and info headers, the compressions it computes and the ones it takes biSizeImage for, its signed 32-bit arithmetic; held to XP's gdi32 in the CPU emulator, `test/host/exgdi_bitssize_hosttest.py`), bitmap/brush attribute side-tables (not exported: Windows XP's Set/ClearBitmapAttributes make a stock object in win32k, which this table is not -- DEFERRED_LOWLEVEL.md E2); **Windows XP's DirectDraw / Direct3D kernel entry points DdEntry1..56** -- what Windows XP's `d3d8thk.dll` imports, so Windows XP SP3's own DirectX 9.0c core (`d3d9.dll`, `d3d8.dll`, `d3d8thk.dll`, from the user's XP SP3 media) runs on Windows 2000: each enters Windows 2000 gdi32's own system call of the same win32k service (Windows 2000's kernel has all 56, numbered two below XP's), after the loaded gdi32 is checked against the service table once; the augmented gdi32 forwards the 56 names. Held to Windows XP's gdi32 in one emulator by `test/host/exgdi_ddentry_hosttest.py`, and on the target by `test/d3d9test.c` (the kernel road, Direct3D 9 and 8). Imports kernel32 only for it |
| ExWsock  | ws2_32, iphlpapi, msafd | 44 | **Windows XP's getaddrinfo / GetAddrInfoW / freeaddrinfo / getnameinfo / GetNameInfoW** (ws2_32: Windows XP SP3's own algorithm -- its argument checks and error codes, the services database, numeric hosts read by Windows XP's RtlIpv4StringToAddress, IPv6 literal names, lookups through Windows 2000's own name space providers; `exwsock_addrinfo.c`; Steam's client resolves its servers with it), **GetAdaptersAddresses and NhGetInterfaceNameFromDeviceGuid** (iphlpapi: Windows XP SP3's own algorithm -- every adapter of the adapter list, then the loopback interface Windows XP always lists, with their unicast addresses, multicast groups, DNS suffix and servers, Network Connections names and Windows XP's packing, over Windows 2000's own data; `exwsock_adapters.c`; Steam's client asks it at start-up), **Windows XP's Network Location Awareness name space (NS_NLA)** (the name space provider XP's mswsock.dll is -- `exwsock_nla.c`, registered by the installer in Winsock's catalog as XP has it, "Network Location Awareness (NLA) Namespace" -- with its client of the NLA service ExSvcHost runs: the networks the machine is connected to, named after their DNS suffix or subnet, with XP's NLA_INTERFACE / NLA_CONNECTIVITY blobs, what changed since the last enumeration, friendly names for the user and for all users; Chromium -- Steam's browser -- asks it whether there is a network), **WSANSPIoctl** (Windows XP's argument checks over Windows 2000's own name space queries, `exwsock_nsquery.c`: SIO_NSP_NOTIFY_CHANGE by event, APC, completion port or window message; the augmented ws2_32 forwards it; a lookup notified of a change goes back to the provider that reported it, as XP's ws2_32 does, kept so on Windows 2000's own lookup object -- ws2_32's own exports are never repointed: WSAStartup checks 106 of them are its own functions; Office's document cache CSI.DLL calls it too), **GetBestInterfaceEx** (iphlpapi; Outlook's MAPI layer: IPv4 and IPv4-mapped destinations answered by Windows 2000's GetBestInterface, other IPv6 destinations ERROR_NOT_SUPPORTED as on an XP without an IPv6 stack), **the ICMP echo functions Windows XP moved into iphlpapi (11): IcmpCreateFile, IcmpCloseHandle, IcmpSendEcho, IcmpSendEcho2, IcmpParseReplies, the IPv6 Icmp6CreateFile / Icmp6SendEcho2 / Icmp6ParseReplies, and the older register_icmp / do_echo_req / do_echo_rep** (Windows XP SP3's own code, `exwsock_icmp.c`: the same requests to the TCP/IP driver as Windows 2000's icmp.dll makes, with XP's handling of a request the driver completes later; IPv6 fails as on an XP without IPv6, which Windows 2000 is) , **Windows XP's ConnectEx / DisconnectEx / SO_UPDATE_CONNECT_CONTEXT in the TCP/IP provider** (the augmented msafd.dll forwards WSPStartup to ExWsock, which answers the two extension GUIDs and the option the way XP's mswsock does, over Windows 2000's afd.sys -- `exwsock_extensions.c`; Steam), **Windows XP's TCP/UDP owner tables (20): GetExtendedTcpTable / GetExtendedUdpTable in every class, AllocateAndGet{Tcp,Udp}ExTable[2]FromStack, Get{Tcp,Udp}ExTable2FromStack, GetOwnerModuleFrom{Tcp,Udp}[6]Entry, Get{Tcp,Udp,Ip,Icmp}StatisticsEx and Get*StatsFromStackEx** (XP SP3's iphlpapi code; the owning process of each endpoint from the handle tables -- afd's address handles -- since Windows 2000's stack records it but does not report it; `exwsock_tcptables.c`, `exwsock_tcpstack.c`, `exwsock_tcpowner.c`; Steam's client imports GetExtendedTcpTable), **CancelIPChangeNotify** (iphlpapi: Windows XP's request to the IP driver, IOCTL_IP_CANCEL_CHANGE_NOTIFY, on iphlpapi's own change-notification handle; ExNtos.sys answers it in front of Windows 2000's IP driver, and the notification ends with ERROR_OPERATION_ABORTED as on XP; Steam's client and Chromium look it up; `exwsock_notify.c`) |
| ExUser   | user32   | 81 | GetWindowRgnBox, **DisableProcessWindowsGhosting** (exported by the augmented user32 for every program: Windows 2000 has no window ghosting to opt out of; MPC-HC's crash reporter imports it), BroadcastSystemMessageExA/W, PrintWindow, IsWinEventHookInstalled, **IsGUIThread** (Windows XP's answer: XP SP3 tests the address of the TEB's client information, never NULL, so TRUE for every thread, and never converts one here; AnyDesk imports it; `test/fibertest.c`), **WTSRegisterSessionNotification / WTSUnRegisterSessionNotification** (XP's checks; WM_WTSSESSION_CHANGE posted to the registered windows for the logons, logoffs, locks and unlocks ExWinlogon records -- `exuser_session.c`, `test/svcsessiontest.c`); **Windows XP's raw input** (`exuser_raw*.c`: GetRawInputDeviceList, GetRawInputDeviceInfoA/W, RegisterRawInputDevices, GetRegisteredRawInputDevices, GetRawInputData, GetRawInputBuffer, DefRawInputProc -- SDL2, which Steam's client imports; the devices from the Plug and Play manager, a mouse's records from its class driver itself, copied by ExNtos.sys (`exuser_rawpointer.c`: the counts it sent at any pointer speed, positions, which mouse), the keyboard's from Windows 2000's low-level hook, delivered by XP's rules, RIDEV_NOLEGACY / CAPTUREMOUSE / NOHOTKEYS, HID devices read directly; a program's own low-level keyboard hook left out while it reads the raw keyboard, as XP does (`exuser_keyhook.c`); `test/rawinputtest.c` gives XP SP3's 33 answers); **GetLayeredWindowAttributes** (`exuser_layered.c`, with user32's SetLayeredWindowAttributes redirected to record what it reports; Chromium Embedded); **Windows XP's extended window style WS_EX_COMPOSITED** (`exuser_composited.c`: user32's CreateWindowExW/A, GetWindowLongW/A, SetWindowLongW/A, GetWindowInfo and SetParent repointed here by the augmented user32, the originals at ordinal-only aliases; XP's creation rules -- dropped under a composited ancestor, refused for a CS_CLASSDC / CS_PARENTDC class -- the style recorded with the window and reported back by every process; Google Chrome 49 creates its menus and bubbles with it; `test/compositedtest.c`); **Windows XP's class style CS_DROPSHADOW and its drop shadow** (`exuser_dropshadow.c`: RegisterClass(Ex)W/A, UnregisterClassW/A, GetClassInfo(Ex)W/A, GetClassLongW/A and SetClassLongW/A repointed here, as Windows 2000's user32 refuses the bit with ERROR_INVALID_PARAMETER -- Chrome 49's menus crashed on it; the shadow is Windows XP's win32k shadow, reverse-engineered: a SysShadow layered window under the owner, its alpha shapes and region shadows, shown, moved, resized, re-ordered and hidden with the owner by XP's rules, and only when "Show shadows under menus" is on (SPI_GETDROPSHADOW, which Windows 2000 already stores); `test/dropshadowtest.c`), **SystemParametersInfoW / A with Windows XP's six per-user DWORD parameters** (`exuser_sysparams.c`: actions 0x2008..0x2013 -- ClickLockTime, the ClearType font-smoothing type, contrast and orientation, the focus border width and height -- repointed here, Windows 2000's originals at aliases 1123 / 1124: Windows 2000's refuses them, so WPF 4's DirectWrite could build no rendering parameters and no WPF 4 window rendered (WGXERR_UCE_RENDERTHREADFAILURE); XP's GET and SET rules measured on XP, its values under Control Panel\\Desktop, a change without SPIF_UPDATEINIFILE kept in a volatile key until logoff, WM_SETTINGCHANGE as XP sends it; `test/sysparamtest.c`), **IsWindowInDestroy, exported by the augmented user32** (`exuser_windowstate.c`: the WFINDESTROY bit Windows 2000's win32k sets in the window as XP's does, read through Windows 2000's GetWindowLong(GWL_WOWWORDS); Windows XP's Text Services Framework, msctf.dll, imports it), **CreateIconIndirect with Windows XP's 32-bpp alpha icons and cursors, repointed here by the augmented user32** (`exuser_alphaicon.c`, the original at alias 1125: a colour bitmap of one plane and 32 bits per pixel with any non-zero alpha byte is an alpha icon, as Windows XP's ProcessAlphaBitmap decides; Windows 2000's pointer and DrawIconEx cannot blend per pixel, so the icon is made with the mask the alpha channel implies -- alpha 0x80 and above drawn in its colour, the rest leaving the screen -- where Windows 2000 drew every transparent pixel black through the program's empty mask: Adobe Photoshop CS4's tool cursors were black squares; `test/alphaicontest.c`), **icons by number that only Windows XP's shell32.dll has** (`exuser_shellicons.c`, user32's PrivateExtractIconsW / A and PrivateExtractIconExW / A: a number that Windows 2000's file has not is looked for in ExShell.dll, which has pictures of ExWrapper's own; the portable media player, 299), **Windows XP's versioned window classes** (`exuser_versionedclass.c`, `exuser_dialogtemplate.c`: the class names of side-by-side assemblies kept apart by version, as Windows XP's user32 and win32k keep them -- RegisterClass(Ex), CreateWindowEx (a class nobody registered yet is registered at its first use by the DLL the context names -- RegisterClassNameW, or the DLL's own initialisation, as Common Controls 6.0 registers its classes in its DllMain: on Windows XP the program loads the DLL first, Office 2010's mso.dll after FindActCtxSectionStringW, a name Windows 2000's kernel32 must not export, so Excel and Publisher started for automation otherwise stopped at "Not enough memory", DEFERRED_LOWLEVEL.md B44), UnregisterClass and GetClassInfo(Ex) map a name through the calling thread's activation context to "<assembly version>!<class>"; GetClassNameW/A, RealGetWindowClass(W/A) and GCW_ATOM give the plain name and its atom; FindWindow(Ex)W/A compare plain names; the ten dialog functions hand Windows 2000's dialog manager the template with its classes mapped; repointed here by the augmented user32, originals at aliases 1126-1145. Windows 2000's comctl32 5.81 and Common Controls 6.0 now live in one process without taking each other's class names -- Windows Explorer's folder windows had lost their toolbar icons and their file lists (DEFERRED_LOWLEVEL.md B43); `test/versionedclasstest.c`: VCLSTEST and VCLSMIX give XP SP3's 19 answers, VCLSLAZY the first-use registration); **winsta's WinStationRegisterConsoleNotification and WinStationUnRegisterConsoleNotification** (`exuser_session.c`: one counted list with wtsapi32's two; `test/consolenotificationtest.c`; B72) |
| ExOle    | ole32    | 6 | CoFreeUnusedLibrariesEx, **CoGetProcessIdentifier** (stable per-process GUID, minted once via CoCreateGuid and cached), **CoRegisterInitializeSpy / CoRevokeInitializeSpy** (XP's per-thread IInitializeSpy chain around CoInitializeEx/CoUninitialize), **StgCreateStorageEx / StgOpenStorageEx with Windows XP's STGOPTIONS version 2** (the augmented ole32 redirects both; Windows 2000 refuses the version-2 block XP added -- the one with a template file -- and Publisher 2010 creates the scratch compound file of every publication with it: without this it could not create a publication and its automation server closed at once. XP's checks in XP's order, then the genuine routine with the version-1 equivalent; a template file's EFS encryption carried over with Windows 2000's own DuplicateEncryptionInfoFile -- `exole_storage.c`, checks in `exole_stgcheck.c` held to XP's code by `test/host/exole_storage_hosttest.py`) |
| ExOleaut | oleaut32 | 79 | **Windows XP's 64-bit integer OLE Automation (VT_I8 / VT_UI8)** — the 55 conversion entry points XP added (VarI8FromStr, VarUI8FromR8, VarBstrFromI8, VarCyMulI8, …; forwarded by name and at XP's own ordinals 329/333-349/360-379/425-441) and XP's handling of the two types in **VariantClear / VariantCopy / VariantCopyInd / VariantChangeType(Ex)**, **DispCallFunc** (64-bit arguments and results) and the **SafeArray** routines (arrays of VT_I8/VT_UI8/VT_INT_PTR/VT_UINT_PTR; arrays of VARIANTs holding 64-bit values: destroy, copy, put/get element, redim), reverse-engineered from XP SP3's oleaut32 5.1.2600.5512 (its rounding, ranges and quirks kept; five XP defects that produce wrong numbers corrected and documented). The augmented oleaut32 redirects those Variant/SafeArray/DispCallFunc exports here, and a request with no 64-bit value goes to the genuine Windows 2000 routine (kept at ordinal-only aliases 1100..1122) unchanged — except that every vector from SafeArrayCreateVector records its element type, as XP's does (Windows 2000's recorded none, so SafeArrayGetVartype failed on them). SharePoint Workspace needs it: it clears a VT_UI8 VARIANT at start-up and ends itself when Windows 2000 refuses. Plus **SetOaNoCache** (ordinal 327 — XP's switch that turns the BSTR cache off; the redirected SysAllocString* / SysReAllocString* / SysFreeString then use the COM task allocator directly), which Firefox-family browsers such as Mypal 78 import by ordinal. Held to XP by `test/oleauti8test.c`, which runs every case through XP's own DLL and ours in one process on Windows 2000 |
| ExUrlmon | urlmon   | 5 | **Internet Explorer's feature control** -- **CoInternetSetFeatureEnabled / CoInternetIsFeatureEnabled / CoInternetIsFeatureEnabledForUrl / CoInternetFeatureSettingsChanged**, which came with Windows XP SP2 and which no Internet Explorer for Windows 2000 has (Outlook's Social Connector imports it statically and does not load without it): Windows XP SP3's per-process, per-thread and per-zone settings, its defaults inside and outside Internet Explorer's own processes, the four FeatureControl registry keys in XP's order with Security_HKLM_only, each read through SHRegGetValueW exactly as XP reads it, the URL actions asked of the machine's own security manager -- reverse engineered from XP SP3's urlmon.dll and held to it, running beside it on XP's own shlwapi.dll in an emulator over thousands of registries and call sequences (`test/host/exurlmon_hosttest.py`), and **CoInternetIsFeatureZoneElevationEnabled**, which Windows Presentation Foundation asks before a page follows a link into a zone with more rights, with Internet Explorer's question to the user in Windows' language (`exurlmon_zonequestion.c`) |
| ExCrypt  | crypt32  | 6 | **Windows XP's crypt32 behaviour** — **CryptProtectData** with XP's optional description (Windows 2000 refuses a NULL one with ERROR_INVALID_PARAMETER; XP stores an empty one: the augmented crypt32 redirects it here, the genuine routine kept at the ordinal-only alias 1100) — SharePoint Workspace protects its new account's secrets with no description, and without it its account wizard ends in "An account could not be created." — and the **binary ⇄ text conversions XP added, CryptBinaryToStringA/W and CryptStringToBinaryA/W** (Base64 with or without PEM headers, hex dumps with addresses and ASCII, the "any" formats; forwarded by name and at XP's own ordinals 1131/1132/1218/1219), which MSO.DLL — loaded by every Office application — delay-imports. Reverse-engineered from XP SP3's crypt32 5.131.2600.5512 with its quirks kept and two defects corrected (a NUL written past the caller's buffer, a binary decode that read past its input); held to XP's own code by `test/host/excrypt_strings_hosttest.py`, which runs both DLLs in one emulator (51886 cases identical apart from the two corrections), and on Windows 2000 by `test/crypt32test.c`; and **CryptSIPRetrieveSubjectGuidForCatalogFile** (Windows XP's: the subject package a catalog member is hashed with -- PE, cabinet or flat --, by name or by handle; Kaspersky Anti-Virus 2019's crpthlpr.ppl; `excrypt_sip.c`; DEFERRED_LOWLEVEL.md B32) |
| ExNls    | kernel32 (locale functions) | 59 | **Windows XP's invariant locale** (`LOCALE_INVARIANT`, LCID 0x007F), which Windows 2000 lacks -- every Windows 2000 locale function refuses that LCID with ERROR_INVALID_PARAMETER, so a `CompareString(LOCALE_INVARIANT, ...)` never matches. The augmented kernel32 redirects its 30 locale functions here (**CompareString, LCMapString, GetLocaleInfo, IsValidLocale, GetStringTypeEx, GetNumberFormat, GetCurrencyFormat, GetDateFormat, GetTimeFormat, GetCalendarInfo, EnumDateFormats(Ex), EnumTimeFormats, EnumCalendarInfo(Ex)**, W and A, and **GetStringTypeA**; the originals at kernel32's ordinal-only aliases 1102..1131); every other locale goes to the original untouched. For the invariant locale: sorting, case mapping and character types with Windows' default table (as English, 0x0409, whose table it is -- LCMapString's flags reach Windows 2000 untouched: it implements Windows XP's linguistic casing natively, with XP's results in every locale, as measured on both systems for every BMP character); Windows XP's own invariant-locale data and buffer/flag contract for locale and calendar information; the invariant formats with English names for numbers, currency, dates and times; the enumerations. Office 2010's licence client compares its licence type ("KMS", "MAK", ...) with it -- without it File > Help showed no product ID and no activation status -- and MSO's COM loader compares server names with "mscoree.dll" the same way. Held to Windows XP SP3's recorded answers (2007 observations, `test/nlsinvariant_xp.h`) on the host (`test/host/exnls_hosttest.py`) and on Windows 2000 (`test/nlsinvarianttest.c`). **Windows Vista's locale names** (21 new kernel32 exports, reverse engineered from Vista SP2's kernel32 and ntdll): **LocaleNameToLCID, LCIDToLocaleName, IsValidLocaleName, Get{User,System}DefaultLocaleName, ResolveLocaleName, EnumSystemLocalesEx, GetLocaleInfoEx, GetCalendarInfoEx, CompareStringEx, LCMapStringEx, Get{Date,Time,Number,Currency}FormatEx, GetNLSVersion(Ex)** and the preferred UI languages (**Get{User,System,Thread}PreferredUILanguages, SetThreadPreferredUILanguages**); a name becomes the LCID Vista gives it and Windows 2000's own locale engine answers, with Vista's checks before it, and what Windows 2000 has no field for (the names, Vista's neutral languages, `LOCALE_SNAME` .. `LOCALE_SLANGDISPLAYNAME`, `LOCALE_IGEOID`, `CAL_SSHORTESTDAYNAME1..7`, also through GetLocaleInfo / GetCalendarInfo for every locale) is Vista SP2's own data -- all 126 Windows 2000 locales have their Vista name (`test/vistanlstest.c`; DEFERRED_LOWLEVEL.md B20). **Windows Vista's linguistic search, FindNLSString / FindNLSStringEx**: Vista SP2's own search code, ported, over the sorting weights Windows 2000's own CompareStringW uses for the locale in this process (the named sort sections it maps, csrss's per-locale exception and ideograph tables included), so it finds exactly what CompareStringW calls equal -- 77,953 searches in 27 locales identical to Vista's code run in the CPU emulator on Windows 2000's tables (`exnls_findnls.c`, `exnls_sorttables.c`, `test/host/exnls_findnls_vista_hosttest.py`). **Vista's linguistic flags for CompareStringEx / LCMapStringEx** -- `LINGUISTIC_IGNORECASE`, `LINGUISTIC_IGNOREDIACRITIC` and `NORM_LINGUISTIC_CASING`, which .NET Framework 4 passes with every comparison: Vista's flag checks in Vista's order, and Vista SP2's comparison and sort-key engines (LongCompareStringW, MapSortKey), ported, over the same Windows 2000 weights (French, Hungarian's doubled compressions, Korean's script order, kana, the word sort's punctuation); every request without those flags is still Windows 2000's own CompareStringW / LCMapStringW (`exnls_linguistic.c`, `exnls_compare.c`, `exnls_sortkey.c`, `test/host/exnls_linguistic_vista_hosttest.py`). **CompareStringOrdinal** (Vista SP2's kernel32 and ntdll code with Windows 2000's own upper case: names compared as the file system compares them) and **EnumDateFormatsExEx, EnumTimeFormatsEx, EnumCalendarInfoExEx** (Windows 2000's enumerations by name, the caller's lParam with every value, Vista's CAL_SSHORTESTDAYNAME1..7 for every calendar; `exnls_ordinal.c`, `exnls_enumex.c`); **GetDurationFormat / GetDurationFormatEx** (Vista SP2's duration pictures, ported; `exnls_duration.c`). Imports kernel32 only, because csrss.exe loads it (user32 and gdi32 import these functions) |
| ExDbghelp | dbghelp (minidumps) | 2 | **Windows XP's minidump writer and reader** -- **MiniDumpWriteDump** and **MiniDumpReadDumpStream**, which Windows 2000's dbghelp.dll (5.0.2195) does not have. Windows XP's error reporting (`faultrep.dll`) and Office 2010's own crash reporter (`DW20.EXE`, "Failed to get minidump") look both up in the system's dbghelp.dll, so on Windows 2000 every error report went without the minidump that makes it useful. The augmented dbghelp forwards both names here. Reverse engineered from XP SP3's dbghelp.dll 5.1.2600.5512 -- the generator behind MiniDumpWriteDump (0x59a8b9b0) and the live-system provider XP's dbghelp itself chooses on Windows 2000 (threads from a Toolhelp snapshot, modules from psapi, the full context with the extended registers): every dump type XP's writer knows (0x7FF), the exception from the caller or from the target, user streams, the include / module / thread / memory callbacks, XP's layout and its quirks (the header's CheckSum holds the writer's status bits, the process times are stored swapped, the memory ranges merge and are carved exactly as XP's do). Given the same process it writes the same file, byte for byte, as Windows XP's dbghelp.dll on Windows 2000: `test/minidumptest.c` compares 26 cases with XP's own DLL on the target, `test/host/exdbghelp_hosttest.py` holds all 2048 dump types, the callbacks and every failure path to a model of XP's rules. Imports kernel32 and version only; psapi and ntdll are found at run time, as XP's provider finds them |
| ExSpool  | winspool.drv | 4 | **Windows XP's printer DEVMODE check** -- **IsValidDevmodeW / IsValidDevmodeA**, which Windows 2000's winspool.drv does not have: TRUE when a DEVMODE is consistent with the size of the buffer it came in (the fixed header present, dmSize + dmDriverExtra inside the buffer, driver data after a DWORD-aligned public part, every field claimed in dmFields inside dmSize), FALSE with ERROR_INVALID_DATA otherwise; a device or form name without a NUL gets one in its last character, as on XP; memory XP's exception handler would catch answers STATUS_ACCESS_VIOLATION. Office 2010's MSO.DLL looks IsValidDevmodeW up in winspool.drv (Word, Excel, PowerPoint, Publisher) and checks the printer DEVMODE stored in a document with it before printing. The augmented winspool.drv forwards both names here. Reverse engineered from XP SP3's winspool.drv 5.1.2600.5512 (its field table byte for byte); held to XP's own functions by `test/host/exspool_hosttest.py` (53,000+ cases in one emulator: result, last error and the whole buffer identical) and on Windows XP and Windows 2000 by `test/devmodetest.c` (read-only and unreadable pages included). **Windows XP SP2's AddPrinterDriverEx flag APD_COPY_FROM_DIRECTORY** -- AddPrinterDriverExW / A, repointed here by the augmented winspool.drv (Windows 2000's own kept at its ordinal-only aliases 1100 / 1101): a printer driver's files taken from the folders the DRIVER_INFO names, where Windows 2000's spooler reads them only from the printer driver directory (ERROR_FILE_NOT_FOUND). XP's rules, read from its localspl.dll with its symbols -- levels 2, 3, 4 and 6, the driver and configuration files local (IsLocalFile) -- then every file staged, as the caller, where Windows 2000's spooler reads it, Windows 2000's own function called without the flag, the printer driver directory left as it was; without the flag, or for a remote spooler, Windows 2000's own function. The XPS Document Writer of .NET Framework 3.0's XML Paper Specification pack, and driver packages written for XP SP2 and later, install this way. `test/printdrivertest.c` on Windows XP and Windows 2000. Imports kernel32 only (winspool and iphlpapi found at run time) |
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

### How many functions, and which

Counted from what the installer package ships by `tools/function_inventory.py`
(`--update` rewrites this block, FUNCTIONS.md's counts and the "Functions"
column above; `--check` tells whether they are current):

<!-- function-inventory:summary:begin (written by tools/function_inventory.py) -->
**1222 functions programs reach on Windows 2000 with ExWrapper**: 702 new exports of Windows 2000's own system DLLs (forwarders to the modules and routines inside the DLLs), 181 Windows XP names for functions Windows 2000 exports by ordinal only or under another name, 257 existing exports repointed to Windows XP's behaviour, and the 82 exports of the new DLLs (uxtheme.dll, bcrypt.dll, ncobjapi.dll) -- across 31 system DLLs. The 36 module DLLs export 1253 functions in all: 998 reached by programs, 84 ExWrapper's own interfaces between its parts, 10 entry points Windows calls (COM, LSA, Winsock, a co-installer), 87 superseded (the system DLL now serves the function itself: Windows XP's name on its own export, or a routine inside it) and 74 implemented but not exported by their system DLL.

| System DLL | New exports | XP names for Windows 2000's own functions | Repointed to Windows XP's behaviour |
|---|---|---|---|
| activeds.dll | 2 | 0 | 0 |
| advapi32.dll | 79 | 0 | 79 |
| comctl32.dll | 0 | 25 | 0 |
| crypt32.dll | 5 | 0 | 1 |
| dbghelp.dll | 3 | 0 | 0 |
| dnsapi.dll | 5 | 0 | 1 |
| gdi32.dll | 57 | 0 | 0 |
| hid.dll | 3 | 0 | 0 |
| imm32.dll | 1 | 0 | 0 |
| iphlpapi.dll | 35 | 0 | 0 |
| kernel32.dll | 168 | 0 | 41 |
| msafd.dll | 0 | 0 | 1 |
| msv1_0.dll | 0 | 0 | 2 |
| msvcrt.dll | 79 | 0 | 14 |
| netapi32.dll | 1 | 0 | 0 |
| ntdll.dll | 111 | 0 | 9 |
| ole32.dll | 3 | 0 | 2 |
| oleaut32.dll | 56 | 0 | 23 |
| psapi.dll | 5 | 0 | 0 |
| rpcrt4.dll | 10 | 0 | 2 |
| setupapi.dll | 13 | 34 | 11 |
| shell32.dll | 12 | 111 | 2 |
| shlwapi.dll | 16 | 11 | 0 |
| urlmon.dll | 5 | 0 | 0 |
| user32.dll | 15 | 0 | 59 |
| winspool.drv | 2 | 0 | 2 |
| winsrv.dll | 0 | 0 | 1 |
| winsta.dll | 4 | 0 | 0 |
| wintrust.dll | 2 | 0 | 3 |
| ws2_32.dll | 7 | 0 | 0 |
| wtsapi32.dll | 3 | 0 | 4 |

| Module DLL | Exports | Reached by programs | ExWrapper interfaces | Entry points Windows calls | Superseded | Not yet exported by the system DLL |
|---|---|---|---|---|---|---|
| Bcrypt.dll | 14 | 14 | 0 | 0 | 0 | 0 |
| ExAds.dll | 2 | 2 | 0 | 0 | 0 | 0 |
| ExAdvapi.dll | 213 | 166 | 43 | 0 | 4 | 0 |
| ExComctl.dll | 27 | 0 | 1 | 0 | 25 | 1 |
| ExCompat.dll | 0 | 0 | 0 | 0 | 0 | 0 |
| ExConsrv.dll | 1 | 0 | 0 | 0 | 0 | 1 |
| ExCore.dll | 19 | 0 | 19 | 0 | 0 | 0 |
| ExCrypt.dll | 6 | 6 | 0 | 0 | 0 | 0 |
| ExDbghelp.dll | 2 | 2 | 0 | 0 | 0 | 0 |
| ExDnsapi.dll | 6 | 6 | 0 | 0 | 0 | 0 |
| ExGdi.dll | 63 | 57 | 0 | 0 | 0 | 6 |
| ExHid.dll | 3 | 3 | 0 | 0 | 0 | 0 |
| ExKernel.dll | 128 | 120 | 2 | 0 | 4 | 2 |
| ExMsi.dll | 3 | 0 | 1 | 0 | 2 | 0 |
| ExMsvcrt.dll | 93 | 93 | 0 | 0 | 0 | 0 |
| ExNls.dll | 59 | 59 | 0 | 0 | 0 | 0 |
| ExNtdll.dll | 181 | 105 | 8 | 0 | 6 | 62 |
| ExOle.dll | 6 | 5 | 0 | 0 | 1 | 0 |
| ExOleaut.dll | 79 | 79 | 0 | 0 | 0 | 0 |
| ExRpcrt4.dll | 13 | 12 | 1 | 0 | 0 | 0 |
| ExSetup.dll | 25 | 24 | 0 | 1 | 0 | 0 |
| ExShell.dll | 48 | 14 | 0 | 0 | 34 | 0 |
| ExShlwap.dll | 27 | 16 | 0 | 0 | 11 | 0 |
| ExSpool.dll | 4 | 4 | 0 | 0 | 0 | 0 |
| ExTrust.dll | 5 | 5 | 0 | 0 | 0 | 0 |
| ExUrlmon.dll | 5 | 5 | 0 | 0 | 0 | 0 |
| ExUser.dll | 81 | 79 | 0 | 0 | 0 | 2 |
| ExVersion.dll | 5 | 5 | 0 | 0 | 0 | 0 |
| ExW2kSvc.dll | 10 | 2 | 4 | 4 | 0 | 0 |
| ExWbem.dll | 4 | 0 | 0 | 4 | 0 | 0 |
| ExWinlogon.dll | 5 | 0 | 5 | 0 | 0 | 0 |
| ExWsock.dll | 44 | 43 | 0 | 1 | 0 | 0 |
| ncobjapi.dll | 10 | 10 | 0 | 0 | 0 | 0 |
| uxtheme.dll | 53 | 53 | 0 | 0 | 0 | 0 |
| wmicookr.dll | 5 | 5 | 0 | 0 | 0 | 0 |
| wmiutils.dll | 4 | 4 | 0 | 0 | 0 | 0 |
<!-- function-inventory:summary:end -->

The functions each Windows 2000 system DLL gains, by name (FUNCTIONS.md has every
module export with how programs reach it; Windows XP's names for the functions
Windows 2000 exports by ordinal only are listed in `tools/augment_sysrepl_office.py`):

<!-- function-inventory:names:begin (written by tools/function_inventory.py) -->
<details><summary><b>activeds.dll</b> -- 2 new, 0 repointed</summary>

New: `BinarySDToSecurityDescriptor`, `SecurityDescriptorToBinarySD`

</details>
<details><summary><b>advapi32.dll</b> -- 79 new, 79 repointed</summary>

New: `A_SHAFinal`, `A_SHAInit`, `A_SHAUpdate`, `CloseCodeAuthzLevel`, `ComputeAccessTokenFromCodeAuthzLevel`, `CreateCodeAuthzLevel`, `CredDeleteA`, `CredDeleteW`, `CredEnumerateA`, `CredEnumerateW`, `CredFree`, `CredGetSessionTypes`, `CredIsMarshaledCredentialA`, `CredIsMarshaledCredentialW`, `CredMarshalCredentialA`, `CredMarshalCredentialW`, `CredProfileLoaded`, `CredReadA`, `CredReadW`, `CredRenameA`, `CredRenameW`, `CredUnmarshalCredentialA`, `CredUnmarshalCredentialW`, `CredWriteA`, `CredWriteW`, `CredpConvertCredential`, `CredpConvertTargetInfo`, `CredpDecodeCredential`, `CredpEncodeCredential`, `EnumerateTraceGuids`, `FlushTraceA`, `FlushTraceW`, `GetInformationCodeAuthzLevelW`, `IdentifyCodeAuthzLevelW`, `IsTokenUntrusted`, `LogonUserExA`, `LogonUserExW`, `LsaLookupNames2`, `MD4Final`, `MD4Init`, `MD4Update`, `MD5Final`, `MD5Init`, `MD5Update`, `ProcessIdleTasks`, `QueryTraceA`, `QueryTraceW`, `RegSaveKeyExA`, `RegSaveKeyExW`, `RegisterIdleTask`, `SaferCloseLevel`, `SaferComputeTokenFromLevel`, `SaferCreateLevel`, `SaferGetLevelInformation`, `SaferIdentifyLevel`, `SaferRecordEventLogEntry`, `SaferiRecordEventLogEntry`, `StopTraceA`, `StopTraceW`, `SystemFunction036`, `TraceMessage`, `TraceMessageVa`, `UnregisterIdleTask`, `UpdateTraceA`, `UpdateTraceW`, `WdmWmiServiceMain`, `WmiCloseTraceWithCursor`, `WmiConvertTimestamp`, `WmiGetFirstTraceOffset`, `WmiGetNextEvent`, `WmiGetTraceHeader`, `WmiOpenTraceWithCursor`, `WmiParseTraceEvent`, `WmiQueryAllDataMultipleA`, `WmiQueryAllDataMultipleW`, `WmiQuerySingleInstanceMultipleA`, `WmiQuerySingleInstanceMultipleW`, `WmiReceiveNotificationsA`, `WmiReceiveNotificationsW`

Windows XP's behaviour: `ChangeServiceConfigA`, `ChangeServiceConfigW`, `CloseTrace`, `ControlTraceA`, `ControlTraceW`, `ConvertSecurityDescriptorToStringSecurityDescriptorA`, `ConvertSecurityDescriptorToStringSecurityDescriptorW`, `ConvertStringSecurityDescriptorToSecurityDescriptorA`, `ConvertStringSecurityDescriptorToSecurityDescriptorW`, `ConvertStringSidToSidA`, `ConvertStringSidToSidW`, `CreateServiceA`, `CreateServiceW`, `CryptAcquireContextA`, `CryptAcquireContextW`, `CryptContextAddRef`, `CryptCreateHash`, `CryptDecrypt`, `CryptDeriveKey`, `CryptDestroyHash`, `CryptDestroyKey`, `CryptDuplicateHash`, `CryptDuplicateKey`, `CryptEncrypt`, `CryptExportKey`, `CryptGenKey`, `CryptGenRandom`, `CryptGetHashParam`, `CryptGetKeyParam`, `CryptGetProvParam`, `CryptGetUserKey`, `CryptHashData`, `CryptHashSessionKey`, `CryptImportKey`, `CryptReleaseContext`, `CryptSetHashParam`, `CryptSetKeyParam`, `CryptSetProvParam`, `CryptSignHashA`, `CryptSignHashW`, `CryptVerifySignatureA`, `CryptVerifySignatureW`, `EnableTrace`, `GetTokenInformation`, `GetUserNameA`, `GetUserNameW`, `LookupAccountNameA`, `LookupAccountNameW`, `LookupAccountSidA`, `LookupAccountSidW`, `LsaLookupNames`, `LsaLookupSids`, `OpenTraceA`, `OpenTraceW`, `ProcessTrace`, `QueryAllTracesA`, `QueryAllTracesW`, `QueryServiceConfigA`, `QueryServiceConfigW`, `RegCreateKeyExA`, `RegCreateKeyExW`, `RegOpenCurrentUser`, `RegOpenKeyExA`, `RegOpenKeyExW`, `RegOpenUserClassesRoot`, `RegisterServiceCtrlHandlerExA`, `RegisterServiceCtrlHandlerExW`, `RemoveTraceCallback`, `SetServiceStatus`, `SetTraceCallback`, `StartServiceA`, `StartServiceCtrlDispatcherW`, `StartServiceW`, `StartTraceA`, `StartTraceW`, `TraceEvent`, `TraceEventInstance`, `WmiCloseBlock`, `WmiOpenBlock`

</details>
<details><summary><b>crypt32.dll</b> -- 5 new, 1 repointed</summary>

New: `CryptBinaryToStringA`, `CryptBinaryToStringW`, `CryptSIPRetrieveSubjectGuidForCatalogFile`, `CryptStringToBinaryA`, `CryptStringToBinaryW`

Windows XP's behaviour: `CryptProtectData`

</details>
<details><summary><b>dbghelp.dll</b> -- 3 new, 0 repointed</summary>

New: `MiniDumpReadDumpStream`, `MiniDumpWriteDump`, `SymFromAddr`

</details>
<details><summary><b>dnsapi.dll</b> -- 5 new, 1 repointed</summary>

New: `DnsFree`, `DnsFreeConfigStructure`, `DnsQueryConfigAllocEx`, `DnsQueryConfigDword`, `DnsSetConfigDword`

Windows XP's behaviour: `DnsQueryConfig`

</details>
<details><summary><b>gdi32.dll</b> -- 57 new, 0 repointed</summary>

New: `DdEntry1`, `DdEntry10`, `DdEntry11`, `DdEntry12`, `DdEntry13`, `DdEntry14`, `DdEntry15`, `DdEntry16`, `DdEntry17`, `DdEntry18`, `DdEntry19`, `DdEntry2`, `DdEntry20`, `DdEntry21`, `DdEntry22`, `DdEntry23`, `DdEntry24`, `DdEntry25`, `DdEntry26`, `DdEntry27`, `DdEntry28`, `DdEntry29`, `DdEntry3`, `DdEntry30`, `DdEntry31`, `DdEntry32`, `DdEntry33`, `DdEntry34`, `DdEntry35`, `DdEntry36`, `DdEntry37`, `DdEntry38`, `DdEntry39`, `DdEntry4`, `DdEntry40`, `DdEntry41`, `DdEntry42`, `DdEntry43`, `DdEntry44`, `DdEntry45`, `DdEntry46`, `DdEntry47`, `DdEntry48`, `DdEntry49`, `DdEntry5`, `DdEntry50`, `DdEntry51`, `DdEntry52`, `DdEntry53`, `DdEntry54`, `DdEntry55`, `DdEntry56`, `DdEntry6`, `DdEntry7`, `DdEntry8`, `DdEntry9`, `GdiGetBitmapBitsSize`

</details>
<details><summary><b>hid.dll</b> -- 3 new, 0 repointed</summary>

New: `HidD_GetInputReport`, `HidD_GetMsGenreDescriptor`, `HidD_SetOutputReport`

</details>
<details><summary><b>imm32.dll</b> -- 1 new, 0 repointed</summary>

New: `ImmDisableTextFrameService`

</details>
<details><summary><b>iphlpapi.dll</b> -- 35 new, 0 repointed</summary>

New: `AllocateAndGetTcpExTable2FromStack`, `AllocateAndGetTcpExTableFromStack`, `AllocateAndGetUdpExTable2FromStack`, `AllocateAndGetUdpExTableFromStack`, `CancelIPChangeNotify`, `GetAdaptersAddresses`, `GetBestInterfaceEx`, `GetExtendedTcpTable`, `GetExtendedUdpTable`, `GetIcmpStatisticsEx`, `GetIcmpStatsFromStackEx`, `GetIpStatisticsEx`, `GetIpStatsFromStackEx`, `GetOwnerModuleFromTcp6Entry`, `GetOwnerModuleFromTcpEntry`, `GetOwnerModuleFromUdp6Entry`, `GetOwnerModuleFromUdpEntry`, `GetTcpExTable2FromStack`, `GetTcpStatisticsEx`, `GetTcpStatsFromStackEx`, `GetUdpExTable2FromStack`, `GetUdpStatisticsEx`, `GetUdpStatsFromStackEx`, `Icmp6CreateFile`, `Icmp6ParseReplies`, `Icmp6SendEcho2`, `IcmpCloseHandle`, `IcmpCreateFile`, `IcmpParseReplies`, `IcmpSendEcho`, `IcmpSendEcho2`, `NhGetInterfaceNameFromDeviceGuid`, `do_echo_rep`, `do_echo_req`, `register_icmp`

</details>
<details><summary><b>kernel32.dll</b> -- 168 new, 41 repointed</summary>

New: `AcquireSRWLockExclusive`, `AcquireSRWLockShared`, `ActivateActCtx`, `AddRefActCtx`, `AddVectoredExceptionHandler`, `ApplicationRecoveryFinished`, `ApplicationRecoveryInProgress`, `AttachConsole`, `BaseCheckAppcompatCache`, `BaseCleanupAppcompatCache`, `BaseCleanupAppcompatCacheSupport`, `BaseDumpAppcompatCache`, `BaseFlushAppcompatCache`, `BaseInitAppcompatCache`, `BaseInitAppcompatCacheSupport`, `BaseUpdateAppcompatCache`, `CheckNameLegalDOS8Dot3A`, `CheckNameLegalDOS8Dot3W`, `CheckRemoteDebuggerPresent`, `CompareStringEx`, `CompareStringOrdinal`, `ConvertFiberToThread`, `CopyLZFile`, `CreateActCtxA`, `CreateActCtxW`, `CreateEventExA`, `CreateEventExW`, `CreateMemoryResourceNotification`, `CreateMutexExA`, `CreateMutexExW`, `CreateSemaphoreExA`, `CreateSemaphoreExW`, `CreateWaitableTimerExA`, `CreateWaitableTimerExW`, `DeactivateActCtx`, `DebugBreakProcess`, `DecodePointer`, `DecodeSystemPointer`, `EncodePointer`, `EncodeSystemPointer`, `EnumCalendarInfoExEx`, `EnumDateFormatsExEx`, `EnumSystemGeoID`, `EnumSystemLocalesEx`, `EnumTimeFormatsEx`, `FindActCtxSectionGuid`, `FindNLSString`, `FindNLSStringEx`, `GetApplicationRecoveryCallback`, `GetApplicationRestartSettings`, `GetCPFileNameFromRegistry`, `GetCalendarInfoEx`, `GetCurrencyFormatEx`, `GetCurrentActCtx`, `GetDateFormatEx`, `GetDllDirectoryA`, `GetDllDirectoryW`, `GetDurationFormat`, `GetDurationFormatEx`, `GetExpandedNameA`, `GetExpandedNameW`, `GetFirmwareEnvironmentVariableA`, `GetFirmwareEnvironmentVariableW`, `GetGeoInfoA`, `GetGeoInfoW`, `GetLocaleInfoEx`, `GetLogicalProcessorInformation`, `GetModuleHandleExA`, `GetModuleHandleExW`, `GetNLSVersion`, `GetNLSVersionEx`, `GetNativeSystemInfo`, `GetNumaAvailableMemory`, `GetNumaAvailableMemoryNode`, `GetNumaHighestNodeNumber`, `GetNumaNodeProcessorMask`, `GetNumaProcessorMap`, `GetNumaProcessorNode`, `GetNumberFormatEx`, `GetProcessDEPPolicy`, `GetProcessHandleCount`, `GetProcessId`, `GetSystemDEPPolicy`, `GetSystemDefaultLocaleName`, `GetSystemPreferredUILanguages`, `GetSystemRegistryQuota`, `GetSystemTimes`, `GetSystemWow64DirectoryA`, `GetSystemWow64DirectoryW`, `GetThreadIOPendingFlag`, `GetThreadPreferredUILanguages`, `GetTimeFormatEx`, `GetUserDefaultLocaleName`, `GetUserGeoID`, `GetUserPreferredUILanguages`, `GetVolumePathNamesForVolumeNameA`, `GetVolumePathNamesForVolumeNameW`, `InitOnceBeginInitialize`, `InitOnceComplete`, `InitOnceExecuteOnce`, `InitOnceInitialize`, `InitializeConditionVariable`, `InitializeSListHead`, `InitializeSRWLock`, `InterlockedFlushSList`, `InterlockedPopEntrySList`, `InterlockedPushEntrySList`, `IsProcessInJob`, `IsValidLocaleName`, `IsWow64Process`, `LCIDToLocaleName`, `LCMapStringEx`, `LZClose`, `LZCloseFile`, `LZCopy`, `LZCreateFileW`, `LZDone`, `LZInit`, `LZOpenFileA`, `LZOpenFileW`, `LZRead`, `LZSeek`, `LZStart`, `LocaleNameToLCID`, `NNNVersion`, `NNNVersionExA`, `NNNVersionExW`, `NNNifyVersionInfoW`, `NeedCurrentDirectoryForExePathA`, `NeedCurrentDirectoryForExePathW`, `NumaVirtualQueryNode`, `QueryActCtxW`, `QueryDepthSList`, `QueryMemoryResourceNotification`, `RegisterApplicationRecoveryCallback`, `RegisterApplicationRestart`, `ReleaseActCtx`, `ReleaseSRWLockExclusive`, `ReleaseSRWLockShared`, `RemoveVectoredExceptionHandler`, `ResolveLocaleName`, `RestoreLastError`, `RtlCaptureContext`, `RtlCaptureStackBackTrace`, `SetDllDirectoryA`, `SetDllDirectoryW`, `SetEnvironmentStringsA`, `SetEnvironmentStringsW`, `SetFileShortNameA`, `SetFileShortNameW`, `SetFirmwareEnvironmentVariableA`, `SetFirmwareEnvironmentVariableW`, `SetProcessDEPPolicy`, `SetThreadPreferredUILanguages`, `SetThreadUILanguage`, `SetUserGeoID`, `SleepConditionVariableCS`, `SleepConditionVariableSRW`, `TryAcquireSRWLockExclusive`, `TryAcquireSRWLockShared`, `TzSpecificLocalTimeToSystemTime`, `UnregisterApplicationRecoveryCallback`, `UnregisterApplicationRestart`, `WTSGetActiveConsoleSessionId`, `WakeAllConditionVariable`, `WakeConditionVariable`, `WerpInitiateRemoteRecovery`, `ZombifyActCtx`

Windows XP's behaviour: `CompareStringA`, `CompareStringW`, `ConvertThreadToFiber`, `CopyFileExA`, `CopyFileExW`, `DeleteFiber`, `EnumCalendarInfoA`, `EnumCalendarInfoExA`, `EnumCalendarInfoExW`, `EnumCalendarInfoW`, `EnumDateFormatsA`, `EnumDateFormatsExA`, `EnumDateFormatsExW`, `EnumDateFormatsW`, `EnumTimeFormatsA`, `EnumTimeFormatsW`, `GetCalendarInfoA`, `GetCalendarInfoW`, `GetCurrencyFormatA`, `GetCurrencyFormatW`, `GetDateFormatA`, `GetDateFormatW`, `GetLocaleInfoA`, `GetLocaleInfoW`, `GetNumberFormatA`, `GetNumberFormatW`, `GetStringTypeA`, `GetStringTypeExA`, `GetStringTypeExW`, `GetTimeFormatA`, `GetTimeFormatW`, `GetVersion`, `GetVersionExA`, `GetVersionExW`, `IsValidLocale`, `LCMapStringA`, `LCMapStringW`, `QueryInformationJobObject`, `SetInformationJobObject`, `VerifyVersionInfoA`, `VerifyVersionInfoW`

</details>
<details><summary><b>msafd.dll</b> -- 0 new, 1 repointed</summary>

Windows XP's behaviour: `WSPStartup`

</details>
<details><summary><b>msv1_0.dll</b> -- 0 new, 2 repointed</summary>

Windows XP's behaviour: `LsaApInitializePackage`, `LsaApLogonUserEx2`

</details>
<details><summary><b>msvcrt.dll</b> -- 79 new, 14 repointed</summary>

New: `??0bad_cast@@AAE@PBQBD@Z`, `??0bad_cast@@QAE@PBD@Z`, `??0exception@@QAE@ABQBDH@Z`, `??_Fbad_cast@@QAEXXZ`, `??_Fbad_typeid@@QAEXXZ`, `__CxxCallUnwindDelDtor`, `__CxxCallUnwindDtor`, `__CxxCallUnwindVecDtor`, `__CxxDetectRethrow`, `__CxxExceptionFilter`, `__CxxFrameHandler2`, `__CxxFrameHandler3`, `__CxxQueryExceptionSize`, `__CxxRegisterExceptionObject`, `__CxxUnregisterExceptionObject`, `__DestructExceptionObject`, `___lc_codepage_func`, `___lc_handle_func`, `___mb_cur_max_func`, `___setlc_active_func`, `___unguarded_readlc_active_add_func`, `__crtCompareStringW`, `__crtGetStringTypeW`, `__crtLCMapStringW`, `__iob_func`, `__pctype_func`, `__uncaught_exception`, `__wcserror`, `_aligned_free`, `_aligned_malloc`, `_aligned_offset_malloc`, `_aligned_offset_realloc`, `_aligned_realloc`, `_cgetws`, `_cputws`, `_cwprintf`, `_cwscanf`, `_except_handler4_common`, `_ftol2`, `_ftol2_sse`, `_ftol2_sse_excpt`, `_getwch`, `_getwche`, `_invalid_parameter`, `_local_unwind4`, `_putwch`, `_resetstkoflw`, `_scprintf`, `_scwprintf`, `_seh_longjmp_unwind4`, `_set_SSE2_enable`, `_snscanf`, `_snwprintf_s`, `_snwscanf`, `_strtoi64`, `_strtoui64`, `_ungetwch`, `_vscprintf`, `_vscwprintf`, `_vsnwprintf_s`, `_wcserror`, `_wcstoi64`, `_wcstoui64`, `_wmakepath_s`, `_wsplitpath_s`, `_wtof`, `memcpy_s`, `sprintf_s`, `strcat_s`, `strcpy_s`, `strncpy_s`, `strnlen`, `swprintf_s`, `vsprintf_s`, `vswprintf_s`, `wcscat_s`, `wcscpy_s`, `wcsncat_s`, `wcsncpy_s`

Windows XP's behaviour: `_CIatan`, `_CIexp`, `_CIlog`, `_CIlog10`, `_CIpow`, `__setusermatherr`, `atan`, `ceil`, `exp`, `floor`, `log`, `log10`, `modf`, `pow`

</details>
<details><summary><b>netapi32.dll</b> -- 1 new, 0 repointed</summary>

New: `CredpValidateTargetName`

</details>
<details><summary><b>ntdll.dll</b> -- 111 new, 9 repointed</summary>

New: `DbgPrintEx`, `DbgQueryDebugFilterState`, `DbgSetDebugFilterState`, `DbgUiIssueRemoteBreakin`, `DbgUiRemoteBreakin`, `ExConServerDllInitialization`, `KiFastSystemCall`, `KiFastSystemCallRet`, `KiIntSystemCall`, `LdrAddRefDll`, `LdrEnumerateLoadedModules`, `LdrLockLoaderLock`, `LdrUnlockLoaderLock`, `NtCompareTokens`, `NtCreateKeyedEvent`, `NtOpenKeyedEvent`, `NtOpenProcessTokenEx`, `NtOpenThreadTokenEx`, `NtQueryDebugFilterState`, `NtQuerySystemEnvironmentValueEx`, `NtReleaseKeyedEvent`, `NtResumeProcess`, `NtSetDebugFilterState`, `NtSetSystemEnvironmentValueEx`, `NtSuspendProcess`, `NtTraceEvent`, `NtUnloadKeyEx`, `NtWaitForKeyedEvent`, `RtlAcquireSRWLockExclusive`, `RtlAcquireSRWLockShared`, `RtlCaptureContext`, `RtlCreateBootStatusDataFile`, `RtlDecodePointer`, `RtlDecodeSystemPointer`, `RtlDllShutdownInProgress`, `RtlDuplicateUnicodeString`, `RtlEncodePointer`, `RtlEncodeSystemPointer`, `RtlFirstEntrySList`, `RtlGetLastWin32Error`, `RtlGetNtVersionNumbers`, `RtlGetSetBootStatusData`, `RtlInitUnicodeStringEx`, `RtlInitializeConditionVariable`, `RtlInitializeSListHead`, `RtlInitializeSRWLock`, `RtlInterlockedFlushSList`, `RtlInterlockedPopEntrySList`, `RtlInterlockedPushEntrySList`, `RtlInterlockedPushListSList`, `RtlIpv4AddressToStringA`, `RtlIpv4AddressToStringExA`, `RtlIpv4AddressToStringExW`, `RtlIpv4AddressToStringW`, `RtlIpv4StringToAddressA`, `RtlIpv4StringToAddressExA`, `RtlIpv4StringToAddressExW`, `RtlIpv4StringToAddressW`, `RtlIpv6AddressToStringA`, `RtlIpv6AddressToStringExA`, `RtlIpv6AddressToStringExW`, `RtlIpv6AddressToStringW`, `RtlIpv6StringToAddressA`, `RtlIpv6StringToAddressExA`, `RtlIpv6StringToAddressExW`, `RtlIpv6StringToAddressW`, `RtlIsThreadWithinLoaderCallout`, `RtlLockBootStatusData`, `RtlMultiAppendUnicodeStringBuffer`, `RtlNtPathNameToDosPathName`, `RtlNtStatusToDosErrorNoTeb`, `RtlQueryDepthSList`, `RtlRandomEx`, `RtlReleaseSRWLockExclusive`, `RtlReleaseSRWLockShared`, `RtlRestoreLastWin32Error`, `RtlRunOnceBeginInitialize`, `RtlRunOnceComplete`, `RtlRunOnceExecuteOnce`, `RtlRunOnceInitialize`, `RtlSetLastWin32Error`, `RtlSleepConditionVariableCS`, `RtlSleepConditionVariableSRW`, `RtlTryAcquireSRWLockExclusive`, `RtlTryAcquireSRWLockShared`, `RtlUnhandledExceptionFilter`, `RtlUnhandledExceptionFilter2`, `RtlUnlockBootStatusData`, `RtlUpdateClonedSRWLock`, `RtlWakeAllConditionVariable`, `RtlWakeConditionVariable`, `RtlpEnsureBufferSize`, `ZwCompareTokens`, `ZwCreateKeyedEvent`, `ZwOpenKeyedEvent`, `ZwOpenProcessTokenEx`, `ZwOpenThreadTokenEx`, `ZwQueryDebugFilterState`, `ZwQuerySystemEnvironmentValueEx`, `ZwReleaseKeyedEvent`, `ZwResumeProcess`, `ZwSetDebugFilterState`, `ZwSetSystemEnvironmentValueEx`, `ZwSuspendProcess`, `ZwTraceEvent`, `ZwUnloadKeyEx`, `ZwWaitForKeyedEvent`, `_vsnwprintf`, `bsearch`, `vDbgPrintEx`, `vDbgPrintExWithPrefix`

Windows XP's behaviour: `LdrInitializeThunk`, `NtQueryInformationProcess`, `NtQuerySystemInformation`, `NtWaitForMultipleObjects`, `RtlCaptureStackBackTrace`, `RtlWalkFrameChain`, `ZwQueryInformationProcess`, `ZwQuerySystemInformation`, `ZwWaitForMultipleObjects`

</details>
<details><summary><b>ole32.dll</b> -- 3 new, 2 repointed</summary>

New: `CoGetProcessIdentifier`, `CoRegisterInitializeSpy`, `CoRevokeInitializeSpy`

Windows XP's behaviour: `StgCreateStorageEx`, `StgOpenStorageEx`

</details>
<details><summary><b>oleaut32.dll</b> -- 56 new, 23 repointed</summary>

New: `SetOaNoCache`, `VarBoolFromI8`, `VarBoolFromUI8`, `VarBstrFromI8`, `VarBstrFromUI8`, `VarCyFromI8`, `VarCyFromUI8`, `VarCyMulI8`, `VarDateFromI8`, `VarDateFromUI8`, `VarDecFromI8`, `VarDecFromUI8`, `VarI1FromI8`, `VarI1FromUI8`, `VarI2FromI8`, `VarI2FromUI8`, `VarI4FromI8`, `VarI4FromUI8`, `VarI8FromBool`, `VarI8FromCy`, `VarI8FromDate`, `VarI8FromDec`, `VarI8FromDisp`, `VarI8FromI1`, `VarI8FromI2`, `VarI8FromR4`, `VarI8FromR8`, `VarI8FromStr`, `VarI8FromUI1`, `VarI8FromUI2`, `VarI8FromUI4`, `VarI8FromUI8`, `VarR4FromI8`, `VarR4FromUI8`, `VarR8FromI8`, `VarR8FromUI8`, `VarUI1FromI8`, `VarUI1FromUI8`, `VarUI2FromI8`, `VarUI2FromUI8`, `VarUI4FromI8`, `VarUI4FromUI8`, `VarUI8FromBool`, `VarUI8FromCy`, `VarUI8FromDate`, `VarUI8FromDec`, `VarUI8FromDisp`, `VarUI8FromI1`, `VarUI8FromI2`, `VarUI8FromI8`, `VarUI8FromR4`, `VarUI8FromR8`, `VarUI8FromStr`, `VarUI8FromUI1`, `VarUI8FromUI2`, `VarUI8FromUI4`

Windows XP's behaviour: `DispCallFunc`, `SafeArrayCopy`, `SafeArrayCopyData`, `SafeArrayCreate`, `SafeArrayCreateEx`, `SafeArrayCreateVector`, `SafeArrayCreateVectorEx`, `SafeArrayDestroy`, `SafeArrayDestroyData`, `SafeArrayGetElement`, `SafeArrayPutElement`, `SafeArrayRedim`, `SysAllocString`, `SysAllocStringByteLen`, `SysAllocStringLen`, `SysFreeString`, `SysReAllocString`, `SysReAllocStringLen`, `VariantChangeType`, `VariantChangeTypeEx`, `VariantClear`, `VariantCopy`, `VariantCopyInd`

</details>
<details><summary><b>psapi.dll</b> -- 5 new, 0 repointed</summary>

New: `EnumPageFilesA`, `EnumPageFilesW`, `GetPerformanceInfo`, `GetProcessImageFileNameA`, `GetProcessImageFileNameW`

</details>
<details><summary><b>rpcrt4.dll</b> -- 10 new, 2 repointed</summary>

New: `I_RpcBindingInqLocalClientPID`, `I_RpcExceptionFilter`, `RpcErrorEndEnumeration`, `RpcErrorGetNextRecord`, `RpcErrorLoadErrorInfo`, `RpcErrorSaveErrorInfo`, `RpcErrorStartEnumeration`, `RpcServerInqCallAttributesA`, `RpcServerInqCallAttributesW`, `RpcServerUnregisterIfEx`

Windows XP's behaviour: `RpcBindingSetAuthInfoExW`, `RpcServerRegisterIfEx`

</details>
<details><summary><b>setupapi.dll</b> -- 13 new, 11 repointed</summary>

New: `SetupDiGetActualSectionToInstallExA`, `SetupDiGetActualSectionToInstallExW`, `SetupGetNonInteractiveMode`, `SetupSetNonInteractiveMode`, `SetupUninstallOEMInfA`, `SetupUninstallOEMInfW`, `SetupVerifyInfFileA`, `SetupVerifyInfFileW`, `pSetupGetRealSystemTime`, `pSetupInstallCatalog`, `pSetupIsUserAdmin`, `pSetupModifyGlobalFlags`, `pSetupVerifyCatalogFile`

Windows XP's behaviour: `SetupDefaultQueueCallback`, `SetupDefaultQueueCallbackA`, `SetupDefaultQueueCallbackW`, `SetupDiBuildDriverInfoList`, `SetupDiCallClassInstaller`, `SetupDiGetWizardPage`, `SetupDiSelectDevice`, `SetupDiSelectOEMDrv`, `SetupInstallFromInfSectionA`, `SetupInstallFromInfSectionW`, `pSetupSetGlobalFlags`

</details>
<details><summary><b>shell32.dll</b> -- 12 new, 2 repointed</summary>

New: `SHCreateFileExtractIconW`, `SHCreateQueryCancelAutoPlayMoniker`, `SHCreateShellItem`, `SHGetAttributesFromDataObject`, `SHGetFolderPathAndSubDirA`, `SHGetFolderPathAndSubDirW`, `SHLimitInputCombo`, `SHLimitInputEdit`, `SHOpenFolderAndSelectItems`, `SHParseDisplayName`, `SHSetLocalizedName`, `SHTestTokenMembership`

Windows XP's behaviour: `SHBindToParent`, `SHGetDesktopFolder`

</details>
<details><summary><b>shlwapi.dll</b> -- 16 new, 0 repointed</summary>

New: `IsCharSpaceA`, `SHCreateStreamOnFileEx`, `SHCreateThreadRef`, `SHLoadIndirectString`, `SHRegGetValueA`, `SHRegGetValueW`, `SHReleaseThreadRef`, `StrCatChainW`, `StrChrNIW`, `StrChrNW`, `StrCmpLogicalW`, `StrRetToBSTR`, `StrStrNIW`, `StrStrNW`, `StrToInt64ExA`, `StrToInt64ExW`

</details>
<details><summary><b>urlmon.dll</b> -- 5 new, 0 repointed</summary>

New: `CoInternetFeatureSettingsChanged`, `CoInternetIsFeatureEnabled`, `CoInternetIsFeatureEnabledForUrl`, `CoInternetIsFeatureZoneElevationEnabled`, `CoInternetSetFeatureEnabled`

</details>
<details><summary><b>user32.dll</b> -- 15 new, 59 repointed</summary>

New: `DefRawInputProc`, `DisableProcessWindowsGhosting`, `GetLayeredWindowAttributes`, `GetRawInputBuffer`, `GetRawInputData`, `GetRawInputDeviceInfoA`, `GetRawInputDeviceInfoW`, `GetRawInputDeviceList`, `GetRegisteredRawInputDevices`, `GetWindowRgnBox`, `IsGUIThread`, `IsWinEventHookInstalled`, `IsWindowInDestroy`, `PrintWindow`, `RegisterRawInputDevices`

Windows XP's behaviour: `CreateDialogIndirectParamA`, `CreateDialogIndirectParamAorW`, `CreateDialogIndirectParamW`, `CreateDialogParamA`, `CreateDialogParamW`, `CreateIconIndirect`, `CreateWindowExA`, `CreateWindowExW`, `DialogBoxIndirectParamA`, `DialogBoxIndirectParamAorW`, `DialogBoxIndirectParamW`, `DialogBoxParamA`, `DialogBoxParamW`, `FindWindowA`, `FindWindowExA`, `FindWindowExW`, `FindWindowW`, `GetClassInfoA`, `GetClassInfoExA`, `GetClassInfoExW`, `GetClassInfoW`, `GetClassLongA`, `GetClassLongW`, `GetClassNameA`, `GetClassNameW`, `GetClassWord`, `GetQueueStatus`, `GetWindowInfo`, `GetWindowLongA`, `GetWindowLongW`, `MsgWaitForMultipleObjects`, `MsgWaitForMultipleObjectsEx`, `PeekMessageA`, `PeekMessageW`, `PrivateExtractIconExA`, `PrivateExtractIconExW`, `PrivateExtractIconsA`, `PrivateExtractIconsW`, `RealGetWindowClass`, `RealGetWindowClassA`, `RealGetWindowClassW`, `RegisterClassA`, `RegisterClassExA`, `RegisterClassExW`, `RegisterClassW`, `SetClassLongA`, `SetClassLongW`, `SetLayeredWindowAttributes`, `SetParent`, `SetWindowLongA`, `SetWindowLongW`, `SetWindowsHookExA`, `SetWindowsHookExW`, `SystemParametersInfoA`, `SystemParametersInfoW`, `UnhookWindowsHook`, `UnhookWindowsHookEx`, `UnregisterClassA`, `UnregisterClassW`

</details>
<details><summary><b>winspool.drv</b> -- 2 new, 2 repointed</summary>

New: `IsValidDevmodeA`, `IsValidDevmodeW`

Windows XP's behaviour: `AddPrinterDriverExA`, `AddPrinterDriverExW`

</details>
<details><summary><b>winsrv.dll</b> -- 0 new, 1 repointed</summary>

Windows XP's behaviour: `ConServerDllInitialization`

</details>
<details><summary><b>winsta.dll</b> -- 4 new, 0 repointed</summary>

New: `RemoteAssistancePrepareSystemRestore`, `WinStationIsHelpAssistantSession`, `WinStationRegisterConsoleNotification`, `WinStationUnRegisterConsoleNotification`

</details>
<details><summary><b>wintrust.dll</b> -- 2 new, 3 repointed</summary>

New: `CryptCATAdminRemoveCatalog`, `CryptCATAdminResolveCatalogPath`

Windows XP's behaviour: `CryptCATAdminAddCatalog`, `CryptCATAdminEnumCatalogFromHash`, `DriverFinalPolicy`

</details>
<details><summary><b>ws2_32.dll</b> -- 7 new, 0 repointed</summary>

New: `FreeAddrInfoW`, `GetAddrInfoW`, `GetNameInfoW`, `WSANSPIoctl`, `freeaddrinfo`, `getaddrinfo`, `getnameinfo`

</details>
<details><summary><b>wtsapi32.dll</b> -- 3 new, 4 repointed</summary>

New: `WTSQueryUserToken`, `WTSRegisterSessionNotification`, `WTSUnRegisterSessionNotification`

Windows XP's behaviour: `WTSEnumerateSessionsA`, `WTSEnumerateSessionsW`, `WTSQuerySessionInformationA`, `WTSQuerySessionInformationW`

</details>
<!-- function-inventory:names:end -->

The original **442 Win32 additions
across 12 host-DLL shims** (kernel32, ntdll, comctl32, shell32, setupapi, shlwapi,
msvcrt, advapi32, gdi32, ws2_32, user32, ole32) are each validated identically on
W2K-shim and XP-native by the comparative harness. Added for the Office 2010 effort:
the **10-export ExW2kSvc** LSA authentication package, and **fourteen more host-DLL shims**
— ExUxTheme (53), ExBcrypt (14), ExRpcrt4 (10), ExMsi (2), ExDnsapi (6), ExOleaut (79), ExCrypt (5),
ExUrlmon (5), ExNls (53, kernel32's locale functions with Windows XP's invariant locale, and Windows Vista's
locale names, named-locale functions, preferred UI languages, linguistic search and linguistic comparison flags),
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
| **ExWmiutils** (wbem\wmiutils.dll) | 0x5C580000, in-process COM server | `OSPPWMI.DLL`, Office's licensing WMI provider (`OSPP.VBS /dstatus`) | **Windows XP's WMI utility classes**, which Windows 2000 never had: the object path parser `CLSID_WbemDefPath` (`IWbemPath`, `IWbemPathKeyList`) and the WQL query parser `CLSID_WbemQuery` (`IWbemQuery`: `Parse`, `GetAnalysis` -- the RPN encoding of a SELECT, the ASSOCIATORS OF / REFERENCES OF analysis, the query text -- `FreeMemory`). OSPPWMI's `Initialize` caches the path parser's class factory and its `ExecQueryAsync` parses every query with the WQL parser, so without them WMI reports 0x80041013 for the provider. Reverse-engineered from XP SP3's wmiutils.dll 5.1.2600.5512 and held to it by a comparative test run on Windows 2000 against XP's own DLL: 8 684 report lines over 12 sections -- 157 path cases (paths of every shape, key values of every CIM type, the setters) and 192 queries (162 WQL statements, 30 association queries) -- byte-identical (`test/wmiutils_xp_reference.txt`). XP's quirks are kept where clients could see them; where XP dereferences a NULL argument and crashes, the call fails with `WBEM_E_INVALID_PARAMETER` instead. Installed into `system32\wbem`, where XP keeps it, and registered (`DllRegisterServer`). Host suite: `test/host/wmiutils_hosttest.py`. |
| **ExBcrypt** (Bcrypt.dll) | 0x5C4C0000, CNG | the SPP crypto surface | A real **Bcrypt.dll for Windows 2000** — which has no CNG at all. Genuine, test-vector-verified SHA-256/384/512, SHA-1, MD5, HMAC-over-any, `BCryptGenRandom`, and RSA PKCS#1 v1.5 `BCryptVerifySignature` + `CryptImportPublicKeyInfoEx2`-equivalent. (Implemented from first principles — W2K has no SHA-2 anywhere to delegate to.) |
| **ExAdvapi** — PROV_RSA_AES (ExAdvapi.dll) | CryptoAPI provider, system-wide through advapi32's forwarders | `osppsvc.exe` (fixes **25004**), every Office application through MSO.DLL (fixes "cannot verify the license") | A **"Microsoft Enhanced RSA and AES Cryptographic Provider" (type 24) for Windows 2000**, which has none: SHA-1/256/384/512, HMAC, AES-128/192/256 (`CryptGenKey`, `CryptDeriveKey`), RSA PKCS#1 v1.5 + OAEP and every key-blob format Office uses, on the shared static crypto library `core/crypto`. The augmented advapi32 forwards its 29 handle-taking CryptoAPI exports to ExAdvapi's dispatcher (originals kept at ordinal-only aliases 1100..1128): native CryptoAPI is always asked first, only ephemeral type-24 requests W2K rejects are served, native handles go to the genuine routines untouched -- so every program and DLL reaches the provider as it reaches rsaenh.dll on XP. Host-verified against Python `cryptography` (359 checks); on-target self-test `aesprovtest.exe` (20/20). crypt32 verifies **SHA-2 certificate signatures** through it once the installer has registered Windows XP SP3's sha256RSA / sha384RSA / sha512RSA entries (whose provider type is PROV_RSA_AES, as on XP) -- `certsha2test.exe`, the same answers as on XP SP3 (Steam's browser, every secure page). |
| **ExUxTheme** (uxtheme.dll) | 0x5C3C0000, 53 exports (48 named + 5 by ordinal) | Office 2010 `setup.exe`, MPC-HC (ordinal 61), pywin32's `_winxptheme`, any XP program that draws themed controls | **Windows XP SP3's uxtheme as it runs with the Windows Classic style** — Windows 2000's look stays the default: no visual style is ever loaded, so every window keeps Windows 2000's classic appearance. XP's export table (the 48 named exports at XP's ordinals, OpenThemeDataEx at ordinal-only #61, the Classic* system functions #43–#46; XP's aliases GetThemeColor = GetThemeEnumValue = GetThemeInt and GetThemeFilename = GetThemeString kept), and XP's own code on that path, ported from its uxtheme.dll: each function's argument checks before the handle check (E_INVALIDARG / E_POINTER / E_HANDLE in XP's order), the window properties SetWindowTheme and EnableThemeDialogTexture keep at XP's fixed atoms (0xA910–0xA917) and their WM_THEMECHANGED, DrawThemeParentBackground's WM_ERASEBKGND / WM_PRINTCLIENT handshake with the parent and its clip region, the system values through a NULL theme (classic colors, brushes, sizes, fonts), EnableTheming's ThemeManager settings and visual-style policy in the user's own hive, GetThemeDocumentationProperty reading a visual-style file's documentation section with XP's parser. Three answers differ from XP's for Windows 2000's own reasons (DrawThemeIcon needs Common Controls 6.0; Windows 2000's user32 has no flat-menu setting; no themeui to reapply a style), documented in DEFERRED_LOWLEVEL.md. Held to XP's uxtheme.dll in one emulator by `test/host/exuxtheme_hosttest.py` (26,370 checks) and on the target by `test/uxthemetest.c` (69 checks, the same on Windows XP SP3 with its Themes service stopped). |
| **ExCompat** (ExCompat.dll, resident) | registry-driven | setup.exe + installed Office apps; `mofcomp.exe` | Raises the OS version *only the named programs* see (to e.g. Windows XP SP3) via `GetVersion`/`GetVersionEx`/`VerifyVersionInfo`, per-application by name from a saved registry entry — the *fcwin2k* model — while the real W2K keeps reporting 5.0 to winlogon, the SCM and everything else. Inside `mofcomp.exe` it also supplies the **Windows 2000 rendering of XP-style WMI provider registrations** (drops the XP-only `__Win32Provider.HostingModel` assignment on the fly), which fixes Office's `InstallOSppMof` 1603. A presented program -- any process whose PEB reports a newer Windows than the running one, whether ExCompat, ExSpoof or a presented parent wrote it -- also reads **the versions of the kernel image and of kernel32.dll as the presented Windows has them** (`exc_systemfiles.c`): kernel32's `LoadResource` gives the version resource of the system directory's `ntoskrnl.exe` and `kernel32.dll` -- read from a view of that very file (the mapped file's name; a copy elsewhere is another file) -- with Windows XP SP3's `5.1.2600.5512` in its `VS_FIXEDFILEINFO`, everything else as on disk, so version.dll's `GetFileVersionInfo` and update.exe's own reading of the mapped file both see it. Microsoft's package installer (`update.exe`) chooses a Windows 2000 or Windows XP payload by that file's version: the XML Paper Specification pack in .NET Framework 3.0 otherwise leaves out the Print Ticket services and the print filter pipeline its Framework then insists on, and Windows Media Player 10's package takes nothing but Windows XP's kernel32.dll (`test/kernelversiontest.c`, KRNLVER.EXE). What the registry says of the version reads the same way in such a program (`exc_registryversion.c`: the service pack's number in `Control\Windows`; `CurrentVersion`, `CurrentBuildNumber`, `CSDVersion` and `ProductName` in `Windows NT\CurrentVersion`). It also follows **Windows XP's compatibility layers and their inheritance** (reverse-engineered from XP SP3's kernel32, apphelp and shimeng; `include/exlayers.h`, DEFERRED_LOWLEVEL.md B45): a program's layers are the ones saved for its long path in the `AppCompatFlags\Layers` store and the ones its environment names in `__COMPAT_LAYER`; a layered process writes its layer back into its own `__COMPAT_LAYER` so the programs it starts inherit it; programs in the system directory or directly in the Windows directory get no inherited layer and drop the variable (`cmd.exe` keeps it), and a program in the system directory never sees a layer's version -- for a child without `user32` its `CreateProcessW` hook applies the same rules from the parent. Held to Windows XP SP3's own answers by `test/layerinheritancetest.c` (LAYERINH 16/16 on XP SP3 with its WIN2000 layer) and `test/host/exlayers_hosttest.py`. One word is ExWrapper's own, `NEWERNT` beside the layer ("Run as newer NT"): a program made for a newer Windows than the layer names sees the one it was made for. |
| **ExSpoof** (ExSpoof.exe) | per-process | one-shot launches | Launches an XP-era target on Windows 2000 by doing two things its own process needs, both in memory only: (1) it **relaxes its own subsystem-version loader gate** (`kernel32!BasepIsImageVersionOk`) so `CreateProcess` will accept a PE whose subsystem version is > 5.0 — e.g. Office 2010 `setup.exe` (subsystem 5.1), which a plain launcher cannot start (`CreateProcess` fails `ERROR_BAD_EXE_FORMAT` / 193); and (2) it writes the chosen newer version into the **target's PEB** before the target executes a single instruction, so the target sees (say) XP SP3 from its very first version check. Touches nothing system-wide — no registry value, no patched on-disk DLL; when it exits there is nothing to undo. The spoof reaches the target's **children** the way Windows XP hands a Compatibility-tab choice down a process tree: ExSpoof sets **`__COMPAT_LAYER`** in the environment the target inherits to the Windows XP layer naming exactly the chosen version (`WINXPSP3` for XP SP3; none, and the variable removed, for the running Windows' own version), and `ExCompat` applies Windows XP's rules to it in every process of that tree (`include/exlayers.h`; DEFERRED_LOWLEVEL.md B45) -- so Adobe Creative Suite 4's disc `Setup.exe`, run once, hands Windows XP SP3 to the installer copy it starts. A Windows Installer package can be the target, too (`ExSpoof setup.msi`): `msiexec.exe` installs it, and the package is told that version. With **`/newer`** nobody has to know the version: ExSpoof takes the oldest Windows that is enough for the program or package, see *Run as newer NT* below. |

### Run as newer NT -- a right click, and nothing to choose

Some programs need Windows XP, some Windows Vista, some a still newer Windows. **Right-click the program, or
the `.msi`, and choose "Run as newer NT"** (in the language of the running Windows): ExSpoof finds out which Windows it needs.
It works for a shortcut as well, and in the Start menu -- not for the shortcuts Windows Installer makes, like Office's: Windows 2000 shows only "Open" in
their menu. Setup makes the entry for `.exe`, `.msi` and `.msp`, the uninstaller takes it away.

**Before the start** ExSpoof looks at the file and takes the *oldest Windows that is enough*, Windows XP SP3 at least. (Not simply
the newest one: a program that hears of Windows 10 uses what only Windows 10 has.)

| What is looked at | What it says |
|---|---|
| the program's header | the Windows it was made for |
| the functions it imports, from Windows' libraries | the Windows that brought them: `kernel32.dll!CreateMutexExW` came with Vista. A table of 2941 functions and 84 libraries newer than Windows XP SP3 (`exspoof_newerfunctions.c`, made by `tools/newer_windows_functions.py` from Microsoft's metadata and the DLLs of Windows XP SP3 and Vista SP2) |
| the libraries beside the program that it loads | the same, for each of them |
| a package's launch conditions | the oldest Windows that none of them refuses |

**After the start** ExSpoofGui watches the program without a window of its own. Many setups ask for the version themselves, show a message and end; no file
says so beforehand. The message is read -- the names and numbers of Windows are the same in every language --, and when
the program has ended, the user is asked:

> "Setup.exe" did not want to run on Windows XP SP3.
> Start it again as Windows Vista SP2?

"Yes" is remembered for this very file (`HKEY_CURRENT_USER\Software\ExWrapper\NewerNT`), so nothing is asked the next time.

**What it starts follows.** The programs and packages of a setup see its Windows, and each that needs a newer one gets that one. An
entry of ExCompat's (*Remembered programs*) for the same name does not count for the program that is run this way.

**Limits.** The Windows version is all this changes: a program that uses functions of Windows Vista that ExWrapper does not have still ends with
Windows' "Entry Point Not Found". The message of a setup that shows it in a window of its own kind -- a web page, a picture --, or from
a COM server (InstallShield's `IDriver.exe`), is not seen; then choose the Windows in ExSpoofGui. DOS programs, 16-bit and 64-bit programs are
treated as Windows treats them.

From a command prompt the same is `ExSpoof /newer program.exe` (or `/newer:vista`: this Windows at least), without the question afterwards.
`test/newernttest.c` (NEWERNT.EXE) checks all of it on the target; DEFERRED_LOWLEVEL.md B54 has the details.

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
  `GetVersion` / `GetVersionEx` / `VerifyVersionInfo` return that version, and the kernel
  image's version resource (`system32\ntoskrnl.exe`, which `update.exe` packages read --
  mapping the file, or through `GetFileVersionInfo` -- to tell Windows 2000 from Windows XP)
  carries the presented Windows' kernel version (Windows XP SP3: 5.1.2600.5512), and so does the
  registry's record of the service pack (`HKLM\System\CurrentControlSet\Control\Windows`,
  value `CSDVersion`, which the XPS Essentials Pack's `update.exe` in .NET Framework 3.5 SP1 reads:
  0x300 for SP3, in that program's own reads only -- DEFERRED_LOWLEVEL.md B31); nothing else
  changes.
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
  Two more forms of an entry: `with=FILE[,FILE...]` after the version restricts it to a program that lies with one
  of these files, seen from its own folder (`update.exe = 5.1.2600.3 with=..\wudfcustom.dll,..\winusb.sys`: Microsoft's
  package installer is the same program in every update, and the entry means the driver frameworks' alone); and
  `svchost.exe -k <group>` is the service host for that one group of services, all others seeing Windows 2000.
- `…\ExWrapper\LoaderRelax` — launchers opted in further (e.g. `services.exe`, `setup.exe`):
  they accept a child of **any** subsystem version, and carry ExCompat into listed children
  that have no `user32` import (the `CreateProcessW` propagation hook below).
- `…\Windows NT\CurrentVersion\Windows\AppInit_DLLs` — loads the resident at process start.

**Windows XP's launch gate, for every program.** Whether a program may be *started* is decided
in the launching process by `kernel32!BasepIsImageVersionOk`, which accepts PE subsystem
versions 3.10 up to the running system's own version: 5.1 on XP, so every XP-built program
starts; 5.0 on Windows 2000, so none does — Word, PowerPoint, Outlook, OneNote, Publisher and
InfoPath 2010 all declare 5.1, and Explorer refuses them with "is not a valid Win32
application" (`ERROR_BAD_EXE_FORMAT`). ExCompat therefore gives every process it loads into
(all but winlogon, lsass, smss and csrss) XP's rule: the gate's entry is redirected, in that
process's copy-on-write view of kernel32, to ExCompat's `ExcIsImageVersionOk` — 3.10 up to 5.1,
exactly XP's range. Programs started that way see the genuine Windows 2000 version unless they
are also listed for a spoof; nothing on disk changes.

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
| `EXCCFG /preset umdf` | Microsoft's driver frameworks: products 6.1.7600, 6.0.6001 and 6.0.6000 -- the driver kits' co-installers and libraries -- in the module entry, XP SP3 for WUDFHost.exe, for `svchost.exe -k WudfServiceGroup` and for the frameworks' own update.exe |
| `EXCCFG /preset wmp10` | product 10.0.0 -- Windows Media Player 10's modules, whose library draws without colours when it sees Windows 2000 -- in the module entry (XP SP3) |
| `EXCCFG /unpreset <preset>` | take a preset's entries out again (the installer runs the six presets above) |
| `EXCCFG /del <image.exe>` | remove one spoof entry |
| `EXCCFG /clear` | remove all spoof entries |
| `EXCCFG /relax <image.exe>` | let `<image.exe>` launch XP-era (subsystem>5.0) children unspoofed |
| `EXCCFG /unrelax <image.exe>` | remove one loader-relax entry |
| `EXCCFG /enable` | register the resident (`AppInit_DLLs`) — entries only take effect after this |
| `EXCCFG /disable` | unregister the resident (restore the clean default) |
| `EXCCFG /baseline` | clean slate before an install: `/disable` + `/clear` + clear loader-relax |

`ver` is a friendly name — `xp`/`xpsp3` (= `5.1.2600.3`, the default), `xpsp2`, `xpsp1`,
`xprtm`, `2003`, `vista`, `win7`, `win8`, `win81`, `win10`, `2000` — or an explicit dotted version such as
`5.1.2600.3`.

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

What makes it *intelligent*: pick a program or a Windows Installer package (Browse…, or pass it on
the command line / drop it on the exe). The window shows which Windows it needs and why (its header, or
the function it imports), and the list behind "Pretend to be" stands on **The Windows it needs**: that is *Run as newer NT*,
above, for a program that has no menu at hand. A certain Windows, from XP to 10, can be chosen instead.
**That is the only choice there is to make**: whatever the program starts and installs sees the same
Windows, packages that Windows Installer's service installs included. Then one **Go** button either:
- **runs it now** — once, through `ExSpoof`; the
  programs it starts get the same version through Windows XP's `__COMPAT_LAYER` (see ExSpoof
  above), so an installer that starts a copy of itself is covered by this one run, or
- **remembers it** — `ExCompatCfg /set` (+ `/relax`), honouring the resident on/off checkbox,
  then asks whether to start it now (a Yes runs it as above). Remembering was what Adobe Creative
  Suite 4's disc `Setup.exe` needed, because it has the *Windows Installer service* start the copy of
  itself it makes; since 2026-12-31 the service hands the version on to what it starts (tested with
  packages made for it, not again with that disc). A remembered entry can be removed from the list
  once the installation is done. A package is not remembered -- its product keeps its Windows by itself --,

by a radio choice. A **Remembered programs** list shows every saved entry with its version and
the resident's state, with **Remove**/**Refresh**. It finds the two tools next to its own exe
(no hardcoded paths) and reads the saved list straight from `HKLM` for display.

Its whole UI is **localized into 15 languages** (English, French, German, Spanish, Italian,
Portuguese, Dutch, Russian, Polish, Turkish, Japanese, Korean, Simplified and Traditional
Chinese, and Arabic) from the shared `include/exlang.h`, selected automatically from the running
Windows' UI language (`GetUserDefaultUILanguage`, Chinese split by sub-language, English
fallback), so it presents itself in the user's own language on every localized Windows 2000 -- in the font of that
Windows' dialogs (`MS Shell Dlg`), with room for the longest translation of each label, and in Arabic from right to left.

### Launching Office 2010 `setup.exe` — the two-part spoof (`ExSpoof` **and** `ExCompat`)

`setup.exe` is a **subsystem-5.1 (Windows XP) GUI image**, so two different Windows 2000
mechanisms must cooperate to run it, in this order. **This is the piece that is easy to forget
— do not launch `setup.exe` directly.**

1. **Getting it born — `ExSpoof`.** A child can only be `CreateProcess`'d if the *launcher's*
   `kernel32!BasepIsImageVersionOk` accepts the child's PE subsystem version. On a Windows 2000
   without the ExCompat resident that gate rejects anything newer than 5.0, so a plain
   `setup.exe` run from a `cmd.exe` fails immediately with **`ERROR_BAD_EXE_FORMAT` (193)** and
   setup never starts — and because it never starts, `AppInit_DLLs`/`ExCompat` never get the
   chance to touch it. (With the resident enabled every process has XP's gate, see above; ExSpoof
   stays the documented launcher because it works whatever the resident's state and puts XP into
   setup's PEB before setup's first instruction.)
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
   XP version, opens *setup's own* launch gate (any version, setup being listed) so setup can
   in turn launch its 5.1 children,
   gives `VerifyVersionInfo` Windows XP's rules (ExVersion's, where the augmented kernel32
   forwards the function to it; otherwise through an in-memory redirect of kernel32's own),
   and installs the `CreateProcessW` propagation hook that injects
   ExCompat into the 5.1 children setup spawns (such as `ose.exe`, which `AppInit_DLLs` alone
   cannot reach because it has no `user32` import). This is why the `EXCCFG /set` + `/relax` +
   `/enable` block above is still required alongside ExSpoof.

In short: **`ExSpoof` launches and spoofs `setup.exe`; `ExCompat` spoofs everything `setup.exe`
spawns.** Neither alone is enough — ExSpoof only hands the version down (the `WINXPSP3` layer in
the `__COMPAT_LAYER` the tree inherits) and ExCompat applies it in each child by Windows XP's
rules, and ExCompat cannot act on a process the loader gate refused to create in the first place. Verified on this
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

The service-account base is **done and verified** (above): `osppsvc` runs as the real S-1-5-20,
both built-in accounts start services, and the state persists across reboot behind one canonical
bring-up. The SPP RPC chain works and the token store populates correctly on W2K (pkeyconfig +
all product licenses, with SHA-256 integrity hashing via the ExBcrypt CNG shim).

Every function the `Ex*` modules implement is now published under its home DLL's own
name: the installer adds the forwarders to the modules to the machine's own system DLLs --
in their own language and at their own update level -- from the package's export-table
recipe (`sysaug\sysdlls.recipe`, `modules/exsetupgui/exaugment.c`; see "The ExWrapper GUI
installer" below), so any program -- not just Office -- finds Windows XP's functions by name
or by ordinal, as on Windows XP (the counts are in "How many functions, and which" above). The Office installation itself, and how each of its blockers was solved,
follows -- in the order they were met.

#### Error 25004 — root cause found and fixed (2026-12-07)

The long-standing **25004 / `SL_E_INVALID_PRODUCT_KEY` (0xC004F050)** at "Installing PIDKEY" is
**solved at the root**. osppsvc's XML license engine (XML-DSIG signatures, XML-Enc encrypted
payloads) opens every license check with
`CryptAcquireContextW(…, PROV_RSA_AES /*24*/, CRYPT_VERIFYCONTEXT)` — the *Microsoft Enhanced RSA
and AES Cryptographic Provider*, which arrived with XP SP3 / Server 2003. Windows 2000 has no
provider of that type, so the call failed with `NTE_PROV_TYPE_NOT_DEF`, no license signature could
be verified, the signed pkeyconfig was never trusted or decrypted, and the product-config
collection stayed empty → 0xC004F050. Confirmed live with a GDB capture filtered to osppsvc
(`vm/capture_cryptoapi.py`). (Everything the earlier investigation proved still holds — not a
cache problem, not the OS version, not timing — and is explained by this one missing provider.
The earlier "crypto excluded" conclusion had only covered CNG/BCrypt, never CryptoAPI.)

**The fix, from foundations — no binary patched, no stub:** ExAdvapi now contains a
**PROV_RSA_AES provider for Windows 2000** with XP SP3's semantics (SHA-1/256/384/512, AES-128/
192/256, RSA PKCS#1 v1.5 and OAEP, every key-blob format osppsvc uses), built on the new shared
static crypto library `core/crypto` (`excrypto.lib`). Its CryptoAPI entry points always ask the
native Windows 2000 CryptoAPI first and serve only the ephemeral type-24 requests Windows 2000
rejects. They first reached `osppsvc.exe` through an in-memory rewrite of its own advapi32 import
slots; since 2026-12-08 the augmented advapi32 forwards its CryptoAPI exports to them, so the
provider is system-wide as on XP (the Office applications need it too -- see "The applications'
own license check" above). Verified on the host against Python `cryptography` (2563 primitive
checks; 359 provider checks including osppsvc's exact call sequences, under ASan/UBSan/TSan) and
on Windows 2000 by the known-answer test `test/aesprovtest.c` (20/20). Details:
`DEFERRED_LOWLEVEL.md` **B13** and the 25004 section; evidence log: `diagnostics/FINDINGS_25004.md`.

**Confirmed on Windows 2000** (installer-based run, Windows Installer policy log of
`ProPlusWW.msi`): every license installs, then `Installing PIDKEY` → `Starting ConsumeRight` →
`InstallExecute. Return value 1` — the product key is accepted.

#### Next blocker — `InstallOSppMof` (Windows Installer 1603) — fixed in ExCompat

With 25004 gone the install reached `InstallFinalize`, whose commit action runs `mofcomp` on Office's
`OSPPWMI.MOF` to register the SPP WMI provider. That MOF sets `HostingModel`, a `__Win32Provider`
property that only Windows XP has (decoupled provider hosting); Windows 2000's WMI schema lacks it and
cannot be extended, so mofcomp failed and the install rolled back. Windows 2000 hosts every provider
in-process, so the right registration is the same MOF without that one assignment: **ExCompat now
renders exactly that, on the fly, inside mofcomp.exe only** (`modules/excompat/exc_mofrender.c` — a
small MOF lexer that removes what Windows XP added to a provider's registration, or, for a provider in a
program of its own, gives the instance a derived class that has it (DEFERRED_LOWLEVEL.md A34);
mofcomp reads a delete-on-close temporary copy; nothing staged, nothing on disk modified, both
UTF-16LE and 8-bit MOFs). Host suite: `test/host/mofrender_hosttest.py`, 3706 checks. (The previous
ExCompat redirected to a hand-copied `OSPPW2K.MOF` that nothing deployed.)

#### Result: Office 2010 Professional Plus installs completely on Windows 2000

Validated on Windows 2000 SP4 + Update Rollup 1 through the installer (run #4, 2026-12-07): the
current `ExWrapperSetup.exe` upgrades the machine and restarts it; the silent ProPlus install then
runs to the end — `Installing PIDKEY` → `Starting ConsumeRight`; `InstallOSppMof`: *"MOF file has
been successfully parsed … Storing data in the repository … Done!"*; `InstallFinalize` returns 1 —
and **setup exits with code 0** ("Successfully installed package: ProPlusWW", "Catalyst execution
finished … Return code: 0"). The Office Software Protection service logs *"Proof of Purchase
installed successfully"* and completes its licensing status check. An acceptance run with the pure
installer build (no diagnostic overlay) and the licensing state via `OSPP.VBS /dstatus` follows;
status in `HANDOFF/STATUS.md`.

#### Next blocker — `OSPP.VBS /dstatus` (WMI 0x80041013) — Windows XP's WMI utility classes

The licensing state is read through Office's own WMI provider, `OSPPWMI.DLL`. On Windows 2000 WMI
answered every query with 0x80041013 (provider load failure): wbemcore.log showed the provider's
`Initialize` failing with 0x80040154, *class not registered*. `OSPPWMI.DLL` is written for XP: its
`Initialize` takes the class factory of XP's WMI object path parser (`CLSID_WbemDefPath`), and its
`ExecQueryAsync` parses each query with XP's WQL parser (`CLSID_WbemQuery`, `IWbemQuery::Parse` +
`GetAnalysis` for the RPN form) -- both served on XP by `system32\wbem\wmiutils.dll`, a DLL Windows
2000 does not have. **ExWmiutils is that DLL for Windows 2000** (`modules/exwmiutils`): both classes
reimplemented from XP SP3's own, and installed and registered by the installer. On Windows 2000 its
report for the 12-section comparative test is byte-identical to XP's DLL's (see the module table).

**Validated on Windows 2000** (installer upgrade run #7, 2026-12-08): `OSPP.VBS /dstatus` answers as
it does on XP -- *"LICENSE NAME: Office 14, OfficeProPlus-KMS_Client edition"*, *"LICENSE STATUS:
---OOB_GRACE---"*, *"ERROR CODE: 0x4004F00C -- the application is running within the valid grace
period"*, *"REMAINING GRACE: 30 days"* (a KMS client with no KMS host in reach).

#### The applications' own license check — "cannot verify the license" fixed (2026-12-08)

Even with the license in its grace period, every Office application painted *"non-commercial use
(Product Activation Failed)"* in its caption, reported *"Microsoft Office Professional Plus 2010
cannot verify the license for this product"* and **closed itself**. Traced with gdb on Windows 2000
and decompiled with Ghidra: MSO.DLL's licensing client opens an authenticated session with the
licensing service -- `CryptAcquireContextA(NULL, NULL, PROV_RSA_AES, CRYPT_VERIFYCONTEXT)`, an
AES-256 session key wrapped (PKCS#1 v1.5) with the service's RSA key and handed over with
`SLSetAuthenticationData`, then **HMAC-SHA1** over every licensing answer, compared with the MAC
the service returns. Windows 2000 had no type-24 provider for MSO (the PROV_RSA_AES provider was
connected to osppsvc.exe only), and the provider had no keyed hashes.

**Fix, from foundations:** the PROV_RSA_AES provider is now **system-wide, as on Windows XP SP3**:
the augmented advapi32 forwards its 29 handle-taking CryptoAPI exports to ExAdvapi's dispatcher,
which keeps calling the genuine Windows 2000 routines (kept at ordinal-only aliases 1100..1128)
for every native handle -- so MSO.DLL inside each application, and crypt32 acting for it, reach
the provider like rsaenh.dll on XP. The provider gained `CALG_HMAC`, `CryptDeriveKey`,
`CryptHashSessionKey` and `CryptSetProvParam`. **Validated** (upgrade run #10): no license alert in
any application, Word's caption reads *"Document1 - Microsoft Word"*, `aesprovtest.exe` 20/20
(including MSO's own acquisition through the system advapi32 and crypt32 using a PROV_RSA_AES
handle). Details: `DEFERRED_LOWLEVEL.md`, B13 and "Office 2010 applications: the license cannot be
verified".

#### The installer is the deployment path

Every fix above ships inside `ExWrapperSetup.exe`, and the VM tests now go through it exactly as a
user would (install or upgrade `/silent /reboot` → restart → permanent Local/Network Service host →
Office launched with the installed spoof tools). The package is assembled from production builds
only (`build/assemble_package.sh`); an upgrade over an older ExWrapper removes the diagnostic DLLs
early test packages carried.


### The Office 2010 applications

Installing Office is half the work; each application must then start on Windows 2000. Every
failure was traced on the guest (gdb on QEMU's stub, `harness/dbg_msgbox_stack.py`) to an XP
foundation Windows 2000 lacks, and implemented from XP SP3's behaviour -- details and the
reverse-engineering notes in `DEFERRED_LOWLEVEL.md`, "Office 2010 applications on Windows 2000":

- **MSO.DLL's version gate** ("The operating system is not presently configured to run this
  application"): MSO's DllMain requires Windows 5.1. ExCompat entries can now be restricted to a
  product version -- `5.1.2600.3 product=14` applies only to images whose product version is 14 --
  and `ExCompatCfg /preset office2010` (run by the installer) writes one for each of the 36 Office
  2010 programs, so earlier Office releases with the same file names still see Windows 2000 --
  and the module entry `*` for product 14, with which ExVersion gives MSO.DLL and Office's other
  modules Windows XP SP3 in programs that are not Office (Explorer, Simple MAPI clients).
- **Side-by-Side in the loader**: the Visual C++ 2008 runtime Office's programs and DLLs use lives
  in WinSxS; ExKernel resolves activation contexts at XP's two points (CreateProcess and
  LoadLibrary) -- including XP's **system default activation context**, through which
  SharePoint Workspace (GROOVE.EXE) and every other program that imports `gdiplus.dll` reach
  GDI+ (Windows XP has no gdiplus.dll in system32).
- **XP APIs the applications import or call**: `SetThreadUILanguage` (InfoPath jumped to address
  0 without it), the memory resource notifications (with the condition events kept by
  ExSvcHost), the XP Shell Item and `SHCreateFileExtractIconW` (shell32 ordinal 743), the COM
  initialize spy, and the kernel32 / ole32 / shlwapi / ws2_32 / rpcrt4 / advapi32 / shell32
  entry points listed in `tools/augment_sysrepl_office.py`, forwarded from the augmented system
  DLLs to the ExWrapper modules that implement them.
- **Windows XP's 64-bit integer OLE Automation** (ExOleaut): SharePoint Workspace clears a
  VT_UI8 VARIANT at start-up and ends itself when Windows 2000's oleaut32 refuses it; it also
  reads the element type of the vectors it creates. ExOleaut gives Windows 2000 XP's VT_I8 /
  VT_UI8 support and XP's vectors, held to XP's own oleaut32 by a 6350-case comparison. With it
  (and Windows XP's CopyFileEx flags, ExKernel) SharePoint Workspace starts.
- **Windows XP's Direct3D 9 on Windows 2000's own kernel** (ExGdi, ExVersion): PowerPoint's
  graphics engine calls Direct3D 9 through a delay-load with no fallback, and Direct3D 9 is part
  of Windows from XP SP2 on. ExWrapper installs Windows XP SP3's own DirectX 9.0c core runtime
  (`d3d9.dll`, `d3d8.dll`, `d3d8thk.dll`, taken from the user's XP SP3 media, below) and gives it
  the kernel entry points it reaches the display driver through: XP's `d3d8thk.dll` imports gdi32's
  DdEntry1..56, and ExGdi enters Windows 2000 gdi32's own system call of the same win32k service
  for each -- Windows 2000's kernel has every one of them. ExVersion answers the Direct3D runtime
  the running system's version even inside a program given Windows XP, so in PowerPoint it takes
  the paths it has for Windows 2000's kernel. A DirectX 8.1 or 9.0c redistributable already
  installed is left as it is. **All 10 applications start** (upgrade acceptance runs #44 to #47),
  and **Word's WordArt gallery no longer ends Word**: it draws its style previews through
  Direct3D 9 as well (`harness/run-wordart-gallery-check.sh` picks styles through Word's own
  interface).
- **Windows XP's crypt32 behaviour** (ExCrypt): SharePoint Workspace protects its new account's
  secrets with `CryptProtectData` and no description, which Windows 2000 refuses and Windows XP
  allows; with ExCrypt (and Windows XP's MSXML 3.0, below) its first-run wizard **creates the account
  and SharePoint Workspace opens its Launchbar**. ExCrypt also adds the binary ⇄ text conversions
  XP added to crypt32 (`CryptBinaryToStringW`, `CryptStringToBinaryW`, ...), which MSO.DLL
  imports, held to XP's own crypt32 case by case.
- **Windows XP's Visual C++ 6.0 C++ runtime** (`msvcp60.dll`): Office's ink components
  (`INKOBJ.DLL`, `INKDIV.DLL`, the pen input service) import it; every Windows XP has it in
  system32, Windows 2000 does not, so they could not load (OneNote tries `INKOBJ.DLL` at every
  start). The installer puts XP SP3's copy (taken from the user's own XP SP3 media) into
  system32 as a shared DLL, and **Office's ink components load**.
- **Windows XP's error reporting** (`faultrep.dll`, with ExNtdll's loader lock): Office's ink
  analysis (`IACOM2.DLL`) imports `faultrep.dll!ReportFault`, which Windows 2000 lacks, so it
  could not load. The installer puts XP SP3's `faultrep.dll` and the two programs it starts
  (`dwwin.exe`, `dumprep.exe`) into system32 the same way and registers the event sources XP
  registers for it; the three ntdll functions `faultrep.dll` imports and Windows 2000 lacks --
  `LdrLockLoaderLock` / `LdrUnlockLoaderLock` (the loader lock, Windows 2000's own) and
  `_vsnwprintf` -- are ExNtdll's, held to XP's own ntdll case by case.
- **Windows XP's credential prompt** (`credui.dll`, with ExAdvapi's Credential Manager
  helpers): Outlook's MAPI layer (`OLMAPI32.DLL`) and SharePoint Workspace (`GROOVE.EXE`)
  delay-load `credui.dll` when a server asks for a password -- on Windows 2000, which has no
  `credui.dll`, that moment ended the program. The installer puts XP SP3's `credui.dll` into
  system32 the same way; the advapi32 functions it imports and Windows 2000 lacks
  (`CredpConvertCredential`, `CredpConvertTargetInfo`, `CredpDecodeCredential`) are ExAdvapi's,
  reverse engineered from XP's advapi32. **The "Connect to" password dialog opens and returns
  what the user typed**, with the same results as on Windows XP (`test/creduitest.c`).
- **Windows XP's storage options** (`STGOPTIONS` version 2, ExOle): Publisher creates the scratch
  file of every publication -- and its save file -- with the version of the block Windows XP
  added, which Windows 2000's ole32 refuses, so **Publisher could make no publication** and,
  started through automation, closed at once. The augmented ole32 hands those calls to ExOle,
  which takes them as XP's ole32 does (checked against XP's own code, with the same results on
  the target as on Windows XP, `test/stgoptstest.c`); Word's 97-2003 save, which names the
  document as the template, keeps an EFS-encrypted document's copy encrypted as on XP. The
  acceptance run's document round trips (`OFFDOC`: Word, Excel, Access and Publisher create,
  save in the 2010 and 97-2003 formats and as PDF, reopen, quit; an Excel chart) all pass.
- **Windows XP's names for comctl32's and shell32's ordinal-only functions**: Office's MSO.DLL
  subclasses its windows through `GetProcAddress(comctl32, "SetWindowSubclass")` -- in Word,
  Excel, PowerPoint, Access, Publisher, OneNote and InfoPath alike. Windows 2000's comctl32 has
  the function (ordinal 410) but exports it without a name, so every one of those windows went
  without its subclass procedure; it also looked up shell32's `SHRestricted` (ordinal 100) in
  vain. Windows XP's comctl32 exports the same ordinals and names 25 of them; the augmented
  comctl32 and shell32 now export those names, pointing at their own code -- the layout of XP's
  DLLs, nothing reimplemented (`test/xpnamestest.c`: the same answers on XP and on Windows 2000).
  Found by tracing every failed `GetProcAddress` of an acceptance run (DEFERRED_LOWLEVEL.md).
- **Windows XP's printer DEVMODE check** (`IsValidDevmodeW` / `IsValidDevmodeA`, ExSpool): Word,
  Excel, PowerPoint and Publisher look it up in winspool.drv to check the printer settings
  stored in a document before printing with them; Windows 2000's winspool.drv has none. The
  augmented winspool.drv forwards both names to ExSpool -- Windows XP's own checks, reverse
  engineered and held to XP's winspool.drv in an emulator and on the target.
- **Office's modules outside Office** (ExVersion): Office 2010's MSO.DLL refuses, in its
  DllMain, any Windows older than XP, and SharePoint Workspace's shell extension GROOVEEX.DLL
  anything older than XP SP3. In Office's own programs ExCompat gives the whole program Windows
  XP SP3, but those modules are loaded by other programs too: Explorer showed none of SharePoint
  Workspace's folder integration (GROOVEEX.DLL failed to load), and a program sending mail
  through Simple MAPI -- Explorer's "Send To > Mail Recipient", any mail-enabled program --
  ended with the delay-load exception 0xC06D007E when Outlook's MAPI layer could not load
  MSO.DLL. kernel32's version functions now answer by the module that asks: Office 2010's
  modules see Windows XP SP3 in every program, with Windows XP's own rules, while Explorer and
  everything else keep seeing Windows 2000 (`test/versiontest.c`: MSO.DLL, GROOVEEX.DLL and
  Simple MAPI in a program that is not Office).
- **InfoPath and directory security descriptors** (ExAds): InfoPath delay-loads activeds.dll's
  ordinal 30, `SecurityDescriptorToBinarySD`, to read a directory object's security descriptor
  (whether a distribution list hides its members); Windows 2000's activeds has neither it nor
  #29, `BinarySDToSecurityDescriptor`, and the delay-load would end InfoPath. The augmented
  activeds forwards both to ExAds -- Windows XP's own conversions, ported step for step and held
  to XP's activeds on the target (`test/adssdtest.c`: 31 conversions, the same bytes and objects
  on both systems).
- **Windows XP's process-shutdown semantics** (ExKernel): OneNote releases Internet Explorer's
  MLang objects while it exits, after Windows 2000's mlang.dll has already destroyed the private
  heap they live in (XP's MLang allocates them where they outlive every detach) -- "Microsoft
  OneNote has encountered a problem" each time OneNote closed. ExKernel keeps XP's lifetime for
  Windows 2000's MLang and makes `RtlDllShutdownInProgress` turn TRUE where XP's does, when
  kernel32 starts the loader's shutdown: **OneNote closes cleanly**.

Besides Update Rollup 1 and Internet Explorer 6 SP1 (which ExWrapper's own setup requires, see
the top of this README), some files come from Microsoft and are supplied by the user, who takes
them from a Windows XP SP3 CD into the package, for its installer to put in place
(`OFFICE_INSTALL.md`): **MSXML 6.0** (`msxml6.dll`, `msxml6r.dll`), without which the setup of
Office 2010 ends before its first window, and **MSXML 3.0 Service Pack 9** (`msxml3.dll`) in the
place of Windows 2000's own Service Pack 5, which does not know the `MaxElementDepth` property
SharePoint Workspace sets on every XML document it creates (its account wizard failed with
"Property name is invalid."); **Windows XP SP3's GDI+ assemblies, its `msvcp60.dll`, its error
reporting** (`faultrep.dll`, `dwwin.exe`, `dumprep.exe`), **its credential prompt** (`credui.dll`)
**and its DirectX 9.0c core runtime** (`d3d9.dll`, `d3d8.dll`, `d3d8thk.dll`: PowerPoint's
OfficeArt calls Direct3D 9, part of Windows on XP SP2 and later; PowerPoint needs the core runtime
only and loads no D3DX library). `tools/xp_winsxs_payload.py` and
`tools/xp_system_payload.py <your XP SP3 CD image or folder>` take them, before the package is built.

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
(see "Direct3D 9" in the Office section), so `libGLESv2.dll`'s import is satisfied. Since
2026-12-23 `d3dcompiler_47.dll`'s CRT functions are provided too: they are Windows **Vista**'s
msvcrt additions (this copy of the compiler does not load on Windows XP SP3 either -- XP's
msvcrt has no `strnlen` -- and Mypal uses its `D3DCompiler_43.dll` there), now Vista's own code
in ExMsvcrt, forwarded by the augmented msvcrt (`DEFERRED_LOWLEVEL.md` B11, E6). On Windows 2000
the compiler loads and compiles: vs_4_0, vs_2_0 and ps_2_0 shaders, listed correctly by its own
D3DDisassemble, and a syntax error or an unknown target answered with the compiler's messages
(X3000, X3506). WebGL itself on Windows 2000 has not been tried.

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

## Running Adobe Creative Suite 4 (Photoshop, Bridge, After Effects) on Windows 2000

Adobe Creative Suite 4 (2008) supports Windows XP SP2 and later. Photoshop CS4
Extended (11.0, updated to 11.0.1) installs as the **30-day trial** from Adobe's
own retail discs (Design Premium) and runs on Windows 2000 + ExWrapper: new
documents, filters (Render > Clouds), painting, Save / Save As in PSD and JPEG,
Open, the tool cursors; **Bridge CS4** (browsing, thumbnails, previews and
metadata over its embedded MySQL cache), **Extension Manager CS4**, **Device
Central CS4** (its Bluetooth task answers as Windows XP does without a radio),
the **ExtendScript Toolkit CS4** (its data browser, scripts run) and the **Adobe
Drive CS4** window and file system driver run too. **After Effects CS4** (9.0,
the trial from the Master Collection disc; it needs a processor with SSE2, as on
Windows XP) runs: compositions, effects, text, the render queue to PSD, AVI and
Windows Media, importing footage -- Windows Media files too --, saving projects.
What it took:

1. **The installers** check the Windows version in their own HTML pages (Windows
   XP SP3 or Vista SP1; Windows 2000 is refused). The disc's `Setup.exe` installs
   a bootstrap package, and the **Windows Installer service** then starts the copy
   of the installer it made (`%CommonProgramFiles%\Adobe\Installers\<id>\Setup.exe`)
   -- a process no program you start is the parent of, so a version given once to
   the first `Setup.exe` (and the compatibility layer it hands down) never reaches
   it; on Windows XP no compatibility layer would reach it either (DEFERRED_LOWLEVEL.md
   B45). The copy has the same name, so **remember** `Setup.exe` as Windows XP SP3:
   in ExSpoofGui (the Start Menu's ExSpoof) pick the disc's `Setup.exe`, choose
   "Windows XP SP3" and "Remembering it for next time", press Go and answer Yes to
   "Start it now?" -- or, from a command prompt, `ExCompatCfg /set Setup.exe xpsp3`
   and `ExCompatCfg /relax Setup.exe` (the tool is in ExWrapper's folder), then
   start `X:\Setup.exe` (X: the disc's drive). Choose the trial, accept the
   licence, install; then remove the `Setup.exe` entry again in the Remembered
   programs list (it applies to every program of that name). Adobe's update
   installer for 11.0.1 was run through ExSpoof (`"%ProgramFiles%\ExWrapper\ExSpoof.exe"
   <update folder>\Setup.exe`, or "Running it now" in ExSpoofGui); if it too says
   that it needs Windows XP, remember it the same way.
2. **Adobe's user-interface library OWL 2.0** (AdobeOwl.dll, shipped by each
   CS4 program in its own build) refuses in OWLInitialize any Windows older than
   XP; the program then fails as its main window opens (Photoshop: an access
   violation in OWLThemeGetBrush after the splash screen; After Effects: "an
   unknown Object Windows Library error", then "After Effects has crashed").
   The installer's **`ExCompatCfg /preset adobecs4`** gives each CS4 program
   built on OWL Windows XP SP3, restricted to its own CS4 product version
   (Photoshop.exe 11, Bridge.exe 3, Adobe Extension Manager CS4.exe 2,
   ExtendScript Toolkit.exe 3, AfterFX.exe 9, Adobe Media Encoder.exe 4,
   Illustrator.exe 14, InDesign.exe 6, Flash.exe, Dreamweaver.exe and
   Fireworks.exe 10, Adobe Drive CS4.exe 4 -- the last six listed from the
   suite discs' payloads, which ship AdobeOwl.dll beside them, not run here).
   Windows 2000's own DLLs in those programs keep seeing Windows 2000, as
   Windows XP's compatibility layers leave System32 and WinSxS modules out of
   their version lie (ExVersion; DEFERRED_LOWLEVEL.md B39) -- told Windows XP,
   Internet Explorer 6's shlwapi.dll sent every file-association query to a
   class only Windows XP's shell32 has, and the file dialogs showed "My
   Documents" without a name.
3. **Common Controls 6.0**: the programs' manifests ask for it, and they get
   comctl32.dll 6.0 from WinSxS with its own buttons and edit controls, as on
   Windows XP (ExNtos.sys's Known DLL rule and ExKernel's side-by-side window
   classes; DEFERRED_LOWLEVEL.md A30, B38). The ExtendScript Toolkit stopped at
   startup with Windows 2000's 5.81, whose tree view asks for its brush before
   ScriptUI is ready.
4. **Photoshop's tool cursors** are 32-bpp alpha cursors with an empty mask
   (ExUser's CreateIconIndirect, above): black squares before, their outlines now.
5. **Bridge CS4** asks the shell whether a folder is a stream (SFGAO_STREAM),
   which Windows 2000's shell answers "yes" for every folder (ExShell's
   SFGAO_STREAM, above): Bridge built its MySQL folder's path one level too high
   and stopped at startup.
6. **Adobe Drive's ADFS.SYS** imports Windows XP's filtered debug print
   (DbgPrintEx and its family: ExNtos.sys, DEFERRED_LOWLEVEL.md A29), and Device
   Central's Bluetooth task imports Windows XP's bthprops.cpl, which the
   installer takes from your own Windows XP SP3 media (`tools/xp_system_payload.py`).
7. **After Effects' Windows Media importer** (WMImport.AEX) imports WMVCore.DLL,
   and its "Windows Media" output module writes through it: the **Windows Media
   Format runtime**, which every Windows XP has and Windows 2000 does not. The
   installer sets Windows XP's up from your own XP SP3 media, as XP's
   wmfsdk.inf does -- the Format SDK, its codecs and the DMO runtime registered,
   the Windows Media DRM client in place of Windows 2000's (DEFERRED_LOWLEVEL.md
   B40). After Effects then imports Windows Media files and renders to them
   (Windows Media Video 9). A Windows Media runtime another program installed
   (Windows Media Player 9 Series for Windows 2000) is left as it is and serves
   After Effects just as well.

As on Windows XP today: the three Adobe AIR payloads (Acrobat.com, Adobe AIR,
Adobe Media Player) are refused by AIR 1.1 itself ("invalid package signature":
their 2008 timestamp's chain is judged at today's date; with the clock set back
to 2010 they install and run on Windows 2000), and After Effects warns that
QuickTime is not installed. Better than on Windows XP: the installers attach to
the console they are started from (AttachConsole) and reopen their output there
without checking it. Started from a command prompt whose last command ended in
`2>&1`, cmd.exe is left without its handle 7, which Windows XP's AttachConsole
names as their standard output, and on Windows XP SP3 they end at once with
0xC000000D ("Adobe Setup has encountered a problem"). ExWrapper's AttachConsole
gives a standard handle that names nothing the console's own screen buffer
instead (CONOUT$), so on Windows 2000 they start from any command prompt
(DEFERRED_LOWLEVEL.md B37).

## InkBall from Windows XP Tablet PC Edition 2005

InkBall, the Tablet PC Edition's pen game (1.7.2600.2180, the 2005 edition's),
runs on Windows 2000 + ExWrapper as it is, with its ink platform: ink drawn with
the mouse, the balls bouncing off it, as on Windows XP. Its files are
Microsoft's and come from your own Tablet PC Edition 2005 media -- Disc 2,
folder `CMPNENTS\TABLETPC\I386`.

**With the ExWrapper installer** (the usual way): before building the package,
run `python3 tools/tabletpc_payload.py <Disc 2 .iso | Disc 2 folder | its I386
folder>`; it takes the five files (each checked) into `build/xp_tabletpc/`, and
`assemble_package.sh` puts them in the package's `tabletpc\` folder. The
installer then sets InkBall up as Windows XP's setup does: `inkball.exe` in
system32, its help in `<Windows>\Help`, the ink platform -- `InkObj.dll` and
`TpcPs.dll` in `<Common Files>\Microsoft Shared\Ink`, `wisptis.exe` in system32
-- registered at the logon after its restart, and the "InkBall" shortcut beside
Windows 2000's own games (`Accessories\Games`, by the localized name the
machine's games.inf gives). Every file is a shared file counted in SharedDLLs.
With Office 2010 installed the ink platform is Office's (Office brings the same
InkObj.dll, TpcPs.dll and wisptis.exe for Windows XP): the installer leaves it
to Office and adds InkBall alone -- should Office be removed later, run the
ExWrapper installer again and it sets the platform up itself. The uninstall
removes what it added; another program's copies stay.

**By hand** (X: the disc's drive), with Windows 2000's own `expand`:

    expand X:\CMPNENTS\TABLETPC\I386\INKBALL.EX_ "%SystemRoot%\system32\inkball.exe"
    expand X:\CMPNENTS\TABLETPC\I386\WISPTIS.EX_ "%SystemRoot%\system32\wisptis.exe"
    md "%CommonProgramFiles%\Microsoft Shared\Ink"
    expand X:\CMPNENTS\TABLETPC\I386\INKOBJ.DL_ "%CommonProgramFiles%\Microsoft Shared\Ink\InkObj.dll"
    expand X:\CMPNENTS\TABLETPC\I386\TABLETPC.CAB -F:TpcPs.dll "%CommonProgramFiles%\Microsoft Shared\Ink"
    regsvr32 "%CommonProgramFiles%\Microsoft Shared\Ink\InkObj.dll"
    regsvr32 "%CommonProgramFiles%\Microsoft Shared\Ink\TpcPs.dll"
    "%SystemRoot%\system32\wisptis.exe" /regserver

then start `inkball.exe`. With Office 2010 installed the ink platform is already
there (Office brings the same InkObj.dll, TpcPs.dll and wisptis.exe for Windows
XP): `inkball.exe` alone is enough. What it uses -- DirectDraw 7, GDI+ from the
side-by-side store through Windows XP's system default activation context, the
pen server's low-level mouse hook -- Windows 2000 + ExWrapper already has
(DEFERRED_LOWLEVEL.md B41). Windows Vista's InkBall is a different program: it
asks for Vista's game licensing.

## Windows XP's WMI

WMI (Windows Management Instrumentation) is how scripts, inventory agents and monitoring
programs ask a computer what it is and what it is doing. Windows 2000 has it, in the version
of 2000; what was written for Windows XP asks for classes, properties and objects it does not
know. With ExWrapper they are there, and answer as on Windows XP SP3:

| | Examples |
|---|---|
| The 56 classes of `root\cimv2` Windows 2000 does not have | `Win32_PingStatus`, `Win32_LoggedOnUser`, `Win32_LogonSession`, `Win32_PhysicalMedia`, `Win32_NTDomain`, `Win32_LocalTime`, `Win32_IP4RouteTable`, `Win32_DiskQuota`, `Win32_USBHub`, `Win32_PnPSignedDriver` |
| What Windows XP added to 21 others | `Win32_Process.CommandLine`, `Win32_NetworkAdapter.NetConnectionID`, `Win32_LogicalDisk.Chkdsk`, the methods of `Win32_Printer`, `Win32_ComputerSystem.JoinDomainOrWorkgroup` |
| The formatted performance classes | `Win32_PerfFormattedData_PerfOS_Processor.PercentProcessorTime`, `..._PerfDisk_LogicalDisk.PercentFreeSpace`; with a refresher, too |
| A disk's health (`root\wmi`) | `MSStorageDriver_ATAPISmartData`, `MSStorageDriver_FailurePredictThresholds`, `ReadLogSectors` and `ExecuteSelfTest` of `MSStorageDriver_FailurePredictFunction` |
| Network adapters, the machine, keyboards (`root\wmi`) | `MSNdis_PhysicalMediumType`, `MSNdis_80211_ServiceSetIdentifier`, `MSNdis_80211_BSSIList`, `MS_SystemInformation`, `MSSmBios_SysidUUIDList`, `MSAcpiInfo`, `MSKeyboard_ExtendedID` |
| What the events in trace files mean (`root\wmi`) | `MSNT_SystemTrace`, `Process_V1_TypeGroup1` and 50 more |
| Programs that show objects, methods and events of their own | `System.Management.Instrumentation` of the .NET Framework, WCF's `root\ServiceModel`, `IWbemDecoupledRegistrar`, `IWbemDecoupledBasicEventProvider` |
| Class files written for Windows XP | `mofcomp` takes a provider's registration with `HostingModel`, `SecurityDescriptor`, ... |
| Events | `Win32_ProcessStartTrace`, `Win32_ModuleLoadTrace`, `Win32_VolumeChangeEvent`, `Win32_ComputerShutdownEvent` |
| Events of services | `MSFT_NetServiceStatusSuccess` (a service runs, is paused, has stopped), `MSFT_NetServiceControlSuccess` (who has told it to), `MSFT_NetServiceStartFailed`, `MSFT_NetServiceCrash` and 29 more; `SELECT * FROM MSFT_SCMEvent` gets them all |
| Event consumers | a program, a line in a file, an entry in the event log, a script, a message |
| Permanent subscriptions made for Windows XP | in `root\subscription`, with `__EventFilter.EventNamespace`; an event's time, `TIME_CREATED` |
| Consumers that work with many events | objects that count and time as long as WMI runs (`MSFT_TransientStateBase`), statements that change objects (`MSFT_UpdatingConsumer`), templates (`MSFT_TemplateBuilder`), events sent on to another computer (`MSFT_ForwardingConsumer`) |
| Who may get whose events, and who may listen | `__Event.SECURITY_DESCRIPTOR`, `IWbemEventSink::SetSinkSecurity`, `__EventFilter.EventAccess`; `IWbemEventProviderSecurity`, `ESM_ACCESS_CHECK` |
| Trace sessions and performance logs (`root\wmi`) | `TraceLogger` (begin, change, stop a session, switch a provider on for it), `SysmonLog` |
| WMI itself | `Msft_Providers` (which providers are loaded, in which process, what they have been asked; suspend or unload one that makes trouble), `Msft_WmiProvider_Counters`, the events of `MSFT_WmiSelfEvent`; `SELECT * FROM MSFT_WmiEssEvent` tells who listens to what |
| The scripting objects | `SWbemRefresher`, `SWbemDateTime`, `object.GetText_(2)` |
| The command `wmic` | `wmic process get name,commandline /format:csv`; also for other computers, a plain Windows 2000 among them: `wmic /node:OFFICE2 /user:Administrator service where "name like 's%'" get name,state` |

The providers and `wmic.exe` are Windows XP's own files, which are not in this repository.
To put them into the package, take them from your own Windows XP Professional SP3 CD before
you build:

    python3 tools/xp_wmi_payload.py <XP SP3 .iso | CD folder | its I386 folder | system32 folder>

It takes the 67 files (each checked) into `build/xp_wmi/`, and `assemble_package.sh` puts
them into the package's `xpwmi\` folder. Without them the package still builds, without
these classes; the formatted performance classes, what the drivers and the machine say in
`root\wmi`, programs' own providers, the events of services, the list of loaded providers,
subscriptions for other namespaces and WMI with Windows XP's calling rules are ExWrapper's own
and always there. The classes are entered at the first start of Windows after
Setup, which takes about half a minute in the background. The uninstall gives Windows 2000 its
own WMI back, class for class.

How it is made, what differs from Windows XP and what is still missing: DEFERRED_LOWLEVEL.md
A34.

## MSConfig and the games of Windows XP

Windows 2000 has Solitaire, FreeCell, Minesweeper and Pinball. Windows XP adds
Hearts, Spider Solitaire and five games played over the Internet, and the System
Configuration Utility, MSConfig. All of them run on Windows 2000 + ExWrapper as
they are. The files are Microsoft's and come from your own Windows XP SP3 x86 CD.

**In the package:** before building it, run

    python3 tools/xp_programs_payload.py <XP SP3 .iso | CD folder | its I386 folder>

It takes the 36 files (each checked) into `build/xp_programs/`, and
`assemble_package.sh` puts them in the package's `xpprogs\` folder. The installer
then sets them up where Windows XP's own setup does, whatever the drives and
folders are called on the machine, as shared files counted in SharedDLLs:

| Program | Where | How to start it |
|---|---|---|
| MSConfig | `<Windows>\PCHealth\HelpCtr\Binaries` | Start -> Run -> `msconfig` (Windows XP has no shortcut for it either) |
| Hearts, Spider Solitaire | `system32` | Start menu -> Programs -> Accessories -> Games |
| Internet Backgammon, Checkers, Hearts, Reversi, Spades | `<Program Files>\MSN Gaming Zone\Windows` | the same menu |

The menu's name is the one the machine's `games.inf` gives, so the games appear
beside FreeCell and Solitaire on every language of Windows 2000. The programs
themselves speak the language of the CD they were taken from.

**MSConfig** shows all seven pages of Windows XP SP3. "Launch System Restore" is
grey, and three entries of the "Tools" page -- Network Diagnostics, Security
Center and System Restore -- cannot be launched: Windows 2000 has none of them.
On a machine that does not start from C: the installer tells MSConfig where the
machine's `boot.ini` is. If you turned something off with MSConfig, choose
"Normal Startup" in it before you uninstall ExWrapper: MSConfig goes with the
uninstall, and what it turned off stays off.

**The Internet games and their servers.** Microsoft switched the games' servers
off on 31 July 2019, so by themselves they find no opponents. They do work with a
server somebody else runs, on your own network or on the Internet -- the
open-source ZoneInternetGamesServer (github.com/provigz/ZoneInternetGamesServer)
is written for them. Nothing in the games has to be changed: give the names they
look for the server's address, in `%SystemRoot%\system32\drivers\etc\hosts`
(open it with Notepad as an administrator; `192.168.1.10` stands for your
server's address):

    192.168.1.10  backgammon.freegames.zone.com
    192.168.1.10  checkers.freegames.zone.com
    192.168.1.10  hearts.freegames.zone.com
    192.168.1.10  reversi.freegames.zone.com
    192.168.1.10  spades.freegames.zone.com
    192.168.1.10  freegames.zone.com

The games connect to TCP port 28805, that server's default; a hosts file cannot
name another port. On a machine whose Internet connection was never set up,
Windows' Internet Connection Wizard opens at the first "Play": close it with "Do
not show the Internet Connection wizard in the future" ticked, and the game goes on.

`test/xpprogramstest.c` (XPPROGT.EXE) checks the installed programs: every file,
the names Start -> Run knows, the shortcuts, the registered client -- and it
starts each program and looks at what it shows (DEFERRED_LOWLEVEL.md B46).

## Implemented so far — kernel32 (validated on Windows 2000 + XP)

### Batch 1 — process, module and system information

| Function | Implementation |
|---|---|
| `GetProcessId` | `NtQueryInformationProcess(ProcessBasicInformation)` → `UniqueProcessId` |
| `GetProcessHandleCount` | `NtQueryInformationProcess(ProcessHandleCount)` |
| `CheckRemoteDebuggerPresent` | `NtQueryInformationProcess(ProcessDebugPort)` ≠ 0 |
| `GetModuleHandleExW` | Windows XP's: finding the module (by name, or `RtlPcToFileHeader` for an address) and taking the reference (`LdrAddRefDll`) are one step under the loader lock; PIN is for ever |
| `GetModuleHandleExA` | name → Unicode through the code page of the file functions, then the same |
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

`IsProcessInJob` was first left out of this batch: its XP primitive, `NtIsProcessInJob`,
does not exist in Windows 2000's kernel. It is now shipped (`exkernel_job.c`, needed by
every Office 2010 application through MSO.DLL), answering from what Windows 2000 does
provide: with a job handle, the job's member list (`JobObjectBasicProcessIdList`) is
searched for the process; for the calling process itself with no job handle,
`QueryInformationJobObject(NULL, …)` succeeds exactly when the caller belongs to a job.
The one question Windows 2000 cannot answer from user mode — whether *another* process
is in *some* job — fails with `ERROR_NOT_SUPPORTED` rather than a guessed answer.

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
exit code `7`), and then the **free disk space** (exit code `8`: the drive, the megabytes needed
and free, see the top of this README). (`/uninstall` is exempt: it only restores the saved
originals.)

Every run, GUI or silent, appends its transcript to **`ExWrapperSetup.log` in the Windows folder**
(where Windows 2000's own updates keep theirs; `%TEMP%` when setup lacks the rights it then
reports), after a header line with the run's kind and time, in UTF-16 so every Windows 2000
language reads back as written; the uninstall adds its run and leaves the file, as Windows' update
logs stay. Setup sends nothing to a serial port unless `/serial` asks for the silent transcript on
COM1 as well (the test machines' capture): on a real machine COM1 may drive a UPS, whose serial
protocol takes single letters as commands.

From its first line on, a thread of Setup's looks for **programs that hang while they are ending**
(Section 2b): with Office installed and an ExWrapper older than 2026-12-30, such a program can
hold up every other one, Setup among them (DEFERRED_LOWLEVEL.md B47). One that listens to WMI and
has a single thread left at two looks, five seconds apart, is ended, and the log names it.

What it does, with an honest per-step log and a progress bar (or, with `/silent`, no window and
an exit code -- the number of steps that reported a problem -- for unattended / scripted
installs):

1. Copies the ExWrapper API modules (`Ex*.dll` + `uxtheme.dll` + `Bcrypt.dll`) into system32 --
   on an upgrade, a module that replaces an earlier copy takes its place at the restart, all of
   them together, as the augmented system DLLs do (staged as `<module>.new`), so that until then
   no process mixes a new module with the earlier ones it holds (a new module importing a
   routine the earlier ExCore lacks would not load: acceptance run #100) --,
   the COM servers of `wbem\` (`wmiutils.dll`, XP's WMI path and query parsers; `ExWbem.dll`,
   WMI's locator with XP's connection flags) into
   `system32\wbem` -- WMI's folder, where XP keeps it -- registering each with its own
   `DllRegisterServer` (the uninstaller calls `DllUnregisterServer` before removing it),
   and -- when the package carries them -- **Windows XP SP3's own side-by-side assemblies**
   (`winsxs\`: GDI+ and the system default assembly through which XP programs load it, laid out
   by `tools/xp_winsxs_payload.py` from the user's own XP SP3 media) into the WinSxS store
   (`%SystemRoot%\WinSxS`, read from the running system): a file already there is kept, every
   file added is recorded, and the uninstaller removes exactly those. Likewise **Windows XP
   SP3's own system32 files Windows 2000 does not ship** (`xpsys\`: `msvcp60.dll`, the Visual
   C++ 6.0 C++ runtime Office's ink components import, `faultrep.dll` -- Windows XP's error
   reporting, which Office's ink analysis imports -- with `dwwin.exe` and `dumprep.exe`, and
   `credui.dll`, Windows XP's credential prompt, which Outlook and SharePoint Workspace load
   for their password dialogs, `d3d9.dll`, `d3d8.dll` and `d3d8thk.dll`, Windows XP's
   DirectX 9.0c core runtime, which PowerPoint's graphics engine calls, and the Windows Media
   Format runtime -- `wmvcore.dll` and its parts, the Windows Media codecs as DirectX Media
   Objects, `msdmo.dll`, the DRM client and the error messages --, from the user's XP SP3
   media by `tools/xp_system_payload.py`) go into system32 as shared files: a
   copy of the same or a newer version another program installed is kept (an older one is
   updated), ExWrapper's use is counted under
   `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\SharedDLLs` like every installer's, and
   the uninstaller removes a file only when no other program counts on it and it is still the
   version ExWrapper counted (a program that replaced it without counting itself made it its
   own). The Direct3D runtime
   is the one exception to "an older one is updated": a `d3d9.dll`, `d3d8.dll` or `d3d8thk.dll`
   another program put there (a DirectX 8.1 or 9.0c redistributable) is left exactly as it is,
   with no reference and no record -- Windows XP's copies need ExWrapper's gdi32 exports; so is
   a DMO runtime (`msdmo.dll`) another program put there. The Windows Media Format runtime is
   one unit, set up as Windows XP's `wmfsdk.inf` sets it up: its codecs, Format SDK, ASF filters
   and DRM client registered (their own `DllRegisterServer`, in XP's order; from RunOnce after
   the restart where they cannot load yet), the Format SDK's codec lists written under
   `HKCR\Windows Media\WMSDK`, and Windows 2000's own protected `drmclien.dll` and `drmstor.dll`
   -- the Windows Media Player 6.4-era DRM client, which lacks what `wmvcore.dll` imports --
   replaced by Windows XP's as a service pack replaces a protected file (this installation's
   catalog vouches for them; the uninstaller puts Windows 2000's back and registers them again).
   A Windows Media runtime another program installed (Windows Media Player 9 Series for
   Windows 2000, a Format runtime redistributable) is left exactly as it is. **MSXML 6.0** is
   registered as Windows XP's setup does it (Office 2010's setup asks for it first of all), and
   **MSXML 3.0** goes from Windows 2000's Service Pack 5 to Windows XP SP3's Service Pack 9, a
   protected file like the two above, unless a newer one is there (what Office and others have
   added to the file types .xml and .xsl stays). The uninstall leaves the store of the user's
   licences (`All Users\DRM`) where it is. With `faultrep.dll`
   the installer registers the event sources Windows XP registers for it ("Application Error",
   "Application Hang", "System Error"), each only where the machine has none of that name, and
   the uninstaller removes those it registered. The event source "Software Restriction Policies",
   whose texts are in `ExAdvapi.dll`, is registered and removed the same way. With `httpapi.dll` and `drivers\http.sys` --
   Windows XP's HTTP Server API, which the .NET Framework's WCF registration uses -- it creates
   the demand-start driver service "HTTP" as Windows XP has it, with the service's
   configuration store (`Parameters\SslBindingInfo` and `Parameters\UrlAclInfo`, which http.sys
   reads its namespace reservations from when it starts), and the uninstaller removes it.
   It also lists Windows XP SP2's print environment for x64 machines, "Windows x64" (directory
   `x64`), in the spooler's environment list (`Control\Print\Environments`) when Windows has none,
   as Windows XP's registry has it: programs written for XP SP2 and later copy their x64 print
   processors and drivers there (the .NET Framework 3.0 XPS pack stops with an error when the
   spooler does not know it). The uninstaller removes it while it is as created (no driver or
   print processor installed for x64 machines since).
   When the package carries them (`tabletpc\`, from the user's own Tablet PC Edition 2005
   Disc 2 by `tools/tabletpc_payload.py`), **InkBall and the Tablet PC ink platform** go where
   Windows XP's setup (tabletpc.inf) puts them -- `inkball.exe` and the pen input server
   `wisptis.exe` in system32, `inkball.chm` in `<Windows>\Help`, the ink objects `InkObj.dll`
   and their proxy/stub `TpcPs.dll` in `<Common Files>\Microsoft Shared\Ink` (Common Files by
   its real name: the shell's, the registry's `CommonFilesDir`) -- as shared files, the ink
   platform registered as XP registers it (the DLLs' own `DllRegisterServer`, `wisptis.exe
   /regserver`; from RunOnce after the restart, the DLLs at once when ExWrapper is active
   already), with the "InkBall" shortcut (its name and tip from `inkball.exe`'s own strings)
   among Windows 2000's own games, in the Start menu group the machine's `games.inf` names.
   An ink platform another program installed (Office 2010's) is left to it -- not touched,
   counted or registered again -- and InkBall alone is added. The uninstaller unregisters the
   servers whose files go, removes the files no other program counts, the shortcut and the
   folders it created.
   When the package carries them (`xpprogs\`, from the user's own Windows XP SP3 CD by
   `tools/xp_programs_payload.py`), **MSConfig and the seven games of Windows XP that Windows
   2000 does not have** are set up the same way, where Windows XP's pchealth.inf, games.inf and
   igames.inf put them ("MSConfig and the games of Windows XP" above): App Paths entries so
   that Start -> Run finds them by name, the Internet games' client registered, the games'
   shortcuts among Windows 2000's own.
   When the package carries them (`xpwmi\`, from the user's own Windows XP SP3 CD by
   `tools/xp_wmi_payload.py`), **Windows XP's WMI providers** go into `system32\wbem\xp`,
   beside Windows 2000's own files of the same names, and run in a process of their own,
   ExWmiPrv.exe; `wmic.exe` goes into `system32\wbem`, and Windows XP's scripting objects are
   registered in the place of Windows 2000's ("Windows XP's WMI" above). The logical disks'
   performance counters, which Windows 2000 has switched off, are switched on.
   A shared file found damaged -- one whose contents never reached the disk, all zeros after a
   crash on a full disk -- is replaced, and running Setup again repairs every file that is
   ExWrapper's alone and no longer the package's.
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
   them in, backing up each original for the uninstaller. Every replacement is staged first
   (the new file copied beside its target, the only step that needs disk space) and then put
   in place by renames alone -- the file in use renamed aside, which NTFS allows even for a
   mapped `kernel32.dll`, the staged copy renamed into its name -- so a failure can never
   leave a system file's name empty; running programs keep the copy they mapped until the
   restart. Only a file that cannot even be renamed is swapped at the restart, with the
   Session Manager's `AllowProtectedRenames` set for that boot (Windows 2000's smss refuses
   -- and deletes -- a restart-time move onto a WFP-protected file without it). A DLL the
   recipe does not fit keeps its own file. It then registers **Windows XP SP3's ten algorithm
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
   once: what Windows XP's kernel does for every program and no
   user-mode code can do in its place -- Windows XP's fast system calls (every processor's
   SYSENTER registers loaded with XP's KiFastCallEntry on Windows 2000's own dispatcher, its
   single-step, virtual-8086 and sleep-state cases included, and SharedUserData's SystemCall /
   SystemCallReturn pointed at the augmented ntdll's KiFastSystemCall / KiFastSystemCallRet,
   Windows XP's 24-byte block byte for byte; set up when smss is created, kept until the
   restart as XP's kernel keeps it); the processor feature SSE2 in the shared user data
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
   calls are in service the driver stays until the restart: an upgrade then puts the new file
   in place for the restart, and the uninstaller disables the service before deleting it.
3. Installs the tools (`ExSpoof`, `ExSpoofGui`, `ExCompatCfg`, `ExSvcAcctd`, `ExSvcHost`,
   `ExWerFault`) into `%ProgramFiles%\ExWrapper`, plus a copy of itself so the uninstaller
   survives the media (with the recipe for the system DLLs, so that it can follow Windows: `/follow`,
   which the co-installer for the computer type and `ExSvcHost` start; DEFERRED_LOWLEVEL.md B18), and
   makes `ExWerFault` the AeDebug debugger -- Windows Vista's application
   recovery and restart for every program that registers for them -- recording the debugger that
   was set before (Windows 2000's Dr. Watson on most machines), to which ExWerFault hands every
   crash on; a debugger that asked the user first keeps asking. The uninstaller puts the
   recorded settings back while the key still names ExWerFault.
4. Registers the OS-version-spoof resident (`ExCompatCfg /enable`), presets the Office 2010
   programs (`ExCompatCfg /preset office2010`: Windows XP SP3 for each of them, and for every
   Office 2010 module in any program through ExVersion, restricted to product version 14 so
   other Office releases are untouched), Google Chrome 49's modules (`/preset chrome49`,
   product 49), the XPS Essentials Pack's (`/preset xpsep`, product 6.0.5824: the .NET
   Framework 3.0's XPS Document Writer driver refuses to load below Windows XP SP2) and Adobe
   Creative Suite 4's programs built on Adobe's OWL library (`/preset adobecs4`: Windows XP SP3
   for Photoshop CS4, Bridge CS4, After Effects CS4, ..., each restricted to its own CS4 product
   version), Microsoft's driver frameworks (`/preset umdf`) and Windows Media Player 10's modules
   (`/preset wmp10`) and installs
   the Local Service /
   Network Service account host service (`ExSvcHost /install`, which also keeps XP's
   low/high memory-condition events, ends the processes of a job whose limits include
   JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE when its last handle is closed, is Windows XP's
   Network Location Awareness service, and has WMI's event providers loaded again when their
   process has been ended). Its path stands in quotation marks in the registry, so that Windows
   never tries a `Program.exe` in the drive's root first; an upgrade corrects an older entry.
5. Installs **Windows Installer 4.5** by deploying its binaries directly (`msi.dll`,
   `msiexec.exe`, `msihnd.dll`, `msimsg.dll`, `msisip.dll` from `msi45\`, plus the message
   resource matching the running Windows' UI language where msi.dll's MUI loader looks for it,
   `system32\MUI\<language id>\msimsg.dll.mui` -- for the system's UI language, and the user's
   when it differs -- and as `MSIMSG.DLL.MUI` beside msimsg.dll for the neutral language; without
   it no message of Windows Installer's own had a text, a question lost its buttons and its answer,
   and an installation run with its own user interface (the .NET Framework 4 setup with
   `/norestart`) saw Windows Installer restart the machine itself): the in-box Installer
   is backed up, the 4.5 files are put into system32 the same staged way as the system DLLs
   above, and MSIServer is re-registered for 4.5 after
   the restart. Each package is told the Windows its own program sees (ExMsi); the entry that gave Windows XP to
   every package until 2026-12-31 is taken back. (Microsoft's KB942288 redistributable is an XP/2003 `Update.exe` package that does
   not lay 4.5 down on Windows 2000, so it is not run.) The verify pass reports the real
   on-disk `msi.dll` version — "pending restart" rather than a bare "Done" until it is live.
6. Creates Start Menu shortcuts — the spoofer (`ExSpoofGui`) and an uninstall entry — via the
   shell's `IShellLink`/`IPersistFile` — and the entry **"Run as newer NT"** in the menu of programs, packages and
   patches (`HKLM\SOFTWARE\Classes\<type>\shell`, for the types `.exe`, `.msi` and `.msp` stand for on this machine).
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
`ExSpoof` (whose loader-gate relaxation was made SP4/Rollup1-independent, see DEFERRED_LOWLEVEL.md).
Its first prerequisite, the MSXML 6.0 runtime, comes with the installer (`OFFICE_INSTALL.md`
step 2), and the install then runs to completion — see "Result: Office 2010 Professional Plus
installs completely on Windows 2000" above for the current status.

## Building

The whole suite and its installer are built by five scripts, in this order:

```
cd build
bash build.sh             # ExCore.dll + every Ex*.dll module, excrypto.lib, ExSvcHost.exe,
                          #   ExSvcAcctd.exe, comptest.exe, aesprovtest.exe, officesmoke.exe
bash build-excompat.sh    # ExCompat.dll (version-spoof resident) + ExCompatCfg.exe +
                          #   ExVersion.dll (kernel32's version functions, per module)
bash build-gui.sh         # ExSpoof.exe + ExSpoofGui.exe
bash build-setup.sh       # ExWrapperSetup.exe
bash assemble_package.sh  # lays out ../dist/ExWrapperSetup (production builds only)
```

Requires `clang` (i686-windows-msvc target), `lld-link`, `llvm-lib`, `llvm-rc` and
`llvm-dlltool`. Every binary is pinned to OS version 5.00, linked with `/Brepro` (so
rebuilding unchanged sources gives byte-identical files), and passed through
`tools/fix_w2k_bss.py` (so the Windows 2000 loader commits zero-initialised globals and the
binaries carry no post-W2K header flags) and `tools/fix_forwarders.py` (so PE export
forwarders carry the exact `lz32.LZ…` target strings W2K expects).

`assemble_package.sh` also needs one input that is **Microsoft binaries and therefore not
in git**; its folder holds a tracked `PLACEHOLDER.txt` saying how to obtain its contents, and
the script stops with a clear message if anything is missing:

- `build/msi45_redist/` — the Windows Installer 4.5 binaries and per-language message
  resources (from Microsoft's Windows Installer 4.5 redistributable).

The system DLLs are not an input: the package carries `build/sysdlls.recipe` (in git) and the
installer applies it to the user's own DLLs. `build/sysrepl_rollup1/` -- the build's 18
augmented Rollup 1 DLLs, generated from your own Windows 2000 SP4 + Rollup 1 files by
`build/augment_system_dlls.sh` and `tools/augment_sysrepl_office.py` (`build/augment_oleaut32.sh`
and `build/augment_crypt32.sh` make OLEAUT32.DLL and CRYPT32.DLL; see `DEFERRED_LOWLEVEL.md` →
"Rollup 1 rebase") -- is needed only to change the augmentation: `tools/sysdll_recipe.py
<pristine originals> build/sysrepl_rollup1 build/sysdlls.recipe` rewrites the recipe, and
`assemble_package.sh` checks the committed recipe against them whenever both folders are present
(`EXW_PRISTINE_DLLS` names the originals').

and three optional inputs of the same kind, from the user's own Windows XP media:

- `build/xp_winsxs/` — Windows XP SP3's GDI+ and system default side-by-side assemblies in XP's
  WinSxS layout, written by `python3 tools/xp_winsxs_payload.py <XP SP3 CD .iso | CD folder |
  XP SP3 WinSxS folder>` (each file checked, byte-for-byte as XP SP3 Setup installs it). Without
  it the package still builds; programs that import `gdiplus.dll` (SharePoint Workspace) then
  cannot find GDI+.
- `build/xp_system/` — Windows XP SP3's system32 files Windows 2000 does not ship
  (`msvcp60.dll`, `faultrep.dll`, `dwwin.exe`, `dumprep.exe`, `credui.dll`), written by
  `python3 tools/xp_system_payload.py <XP SP3 CD .iso | CD folder | XP SP3 system32 folder>`
  (each file checked: an x86 image with the expected fixed file version). Without it the
  package still builds; Office's ink components (OneNote's ink among them) then miss
  `msvcp60.dll`, its ink analysis `faultrep.dll`, and Outlook's and SharePoint Workspace's
  password prompt `credui.dll`.
- `build/xp_tabletpc/` — InkBall and the Tablet PC ink platform from Windows XP Tablet PC
  Edition 2005 (`inkball.exe`, `inkball.chm`, `wisptis.exe`, `InkObj.dll`, `TpcPs.dll`),
  written by `python3 tools/tabletpc_payload.py <Disc 2 .iso | Disc 2 folder | its I386
  folder>` (each checked: an x86 image of the expected release, the help a compiled HTML help
  file). Without it the package still builds, without InkBall.
- `build/xp_programs/` — MSConfig and the games of Windows XP that Windows 2000 does not have
  (36 files, 10 MB), written by `python3 tools/xp_programs_payload.py <XP SP3 CD .iso | CD
  folder | its I386 folder>` (each checked likewise). Without it the package still builds,
  without them.
- `build/xp_wmi/` — Windows XP's WMI providers with their class files, `wmic.exe` and the
  scripting library (67 files, 8 MB), written by `python3 tools/xp_wmi_payload.py <XP SP3 CD
  .iso | CD folder | its I386 folder | XP SP3 system32 folder>` (each checked; it also writes
  the two files that take the classes out again). Without it the package still builds, without
  the classes that need them.

The installer-based test harness (data disk + acceptance run on a clean SP4 + Rollup 1
image) is described in `harness/INSTALL_NOTES.md`.

## Deploying

Copy `ExCore.dll` plus whichever `Ex*.dll` modules an application needs into a directory
on its DLL search path (the application's own folder is searched first, which is the
simplest option). An application uses the shimmed functions either by resolving them with
`GetProcAddress`, or by having its import table redirected to the matching `Ex*` module.

## Source layout

```
  include/excore.h              shared Win32 types + ExCore public API
  include/excrypto.h            the shared crypto library's API (see core/crypto)
  include/exlang.h              the 15-language UI string table (installer, ExSpoofGui)
  include/exverpresets.h        friendly name <-> Windows version table, Windows XP to 10 (ExSpoof,
                                ExSpoofGui, ExCompatCfg, ExMsi)
  include/exlayers.h            Windows XP's compatibility layers and their inheritance through
                                __COMPAT_LAYER (ExCompat, ExSpoof, ExMsi, the host test)
  include/exgiven.h             how ExCompat learns that ExSpoof has given a program its version
  include/exidentity.h          a thread that acts for a client is its own process again for a
                                moment (ExAdvapi, ExKernel, ExMsi)
  include/exwer.h               Windows Vista's application recovery and restart block behind the
                                PEB (ExKernel keeps it, ExWerFault reads it from a crashed program)
  include/exunloadkey.h, exidletasks.h  what two parts of ExWrapper share for registry
                                hives that are still in use, and for idle tasks
  core/excore.c, exformat.c     ExCore.dll - shared runtime (resolver, CP_ACP, status map,
                                printf engine); exaskservice.c: a program asks ExWrapper's service
  core/crypto/                  excrypto.lib - static SHA-1/2, MD5, AES, RSA (Montgomery, CRT),
                                PKCS#1 v1.5 and OAEP, linked into the modules that need them
  modules/ex<area>/             one module per host DLL (exkernel, exntdll, exadvapi, exrpcrt4, ...)
     <area>*.c  <area>.def         its implementation + export table
  modules/excompat/             ExCompat.dll (per-application version spoof resident with
                                product-qualified entries, mofcomp MOF rendering) + ExCompatCfg.exe
  modules/exkernel/exsxs*.c     Side-by-Side: manifest parser, WinSxS store resolver, PE reader,
                                process/system default contexts, loader integration; beside it,
                                exkernel_shutdown.c (Windows XP's process-shutdown semantics at
                                the same kernel32 -> ntdll boundary, exkernel_loader.h) and
                                exkernel_moduleparts.c (ExWrapper's part of a Windows DLL, started
                                in the programs that load that DLL: ExMsi's in Windows Installer,
                                ExAdvapi's in secur32.dll), both under the loader lock
  modules/exmsi/                ExMsi.dll - Windows Installer follows the program (exmsi_private.h
                                says how): whom an installation works for (exmsi_following.c), the
                                package told by a transform (exmsi_compatibility.c,
                                exmsi_transform.c), what the installation starts
                                (exmsi_process.c), a package nobody has chosen a Windows for
                                (exmsi_analysis.c) and its conditions (exmsi_condition.c)
  modules/exsetup/exsetup_computertype.c  the co-installer that has ExWrapper's setup follow a
                                change of the computer type in Device Manager
  modules/exshell/exshell_item.c  the XP Shell Item (SHCreateShellItem) and, beside it,
                                exshell_extracticon.c (SHCreateFileExtractIconW) and
                                exshell_autoplay.c (programs that refuse AutoPlay)
  modules/exntos/               ExNtos.sys, ExWrapper's kernel-mode part (a boot-start kernel
                                driver: Windows XP's fast system calls -- the SYSENTER entry,
                                exntos_fastcall.c --, Windows XP's processor feature SSE2 in the
                                shared user data; Windows XP's exports for drivers,
                                exntos_exports.c, in tables inside the kernel's, the HAL's and
                                the libraries' own images, exntos_exporttable.c; the device
                                \Device\ExNtos with Windows XP's process and
                                handle information answers -- exntos_procinfo.c (with class
                                27, a process's image file name), exntos_imagename.c (XP's
                                whole image names), exntos_handleinfo.c; the NUMA classes 55
                                and 60, exntos_numa.c; the mice's own records for raw input,
                                exntos_pointer.c; no waiting for IDE drives that are not
                                there, exntos_idesearch.c; Windows XP's device control codes
                                for Windows 2000's drivers, exntos_ctlcodes.c with
                                exntos_diskcodes.c, exntos_classcodes.c, exntos_cdromcodes.c,
                                exntos_aacscodes.c, exntos_mountcodes.c, exntos_atacodes.c,
                                exntos_usbcodes.c, exntos_ipcodes.c, exntos_securitycodes.c,
                                exntos_dynamicdisks.c (exntos_ldm.c reads what dynamic disks say
                                about their volumes); USB: transfers of any length,
                                exntos_usbtransfer.c, and devices that say themselves which
                                driver they are for, exntos_usbmsdescriptors.c; a failed device
                                started again, exntos_devicerestart.c; the brightness of a
                                notebook's panel,
                                exntos_brightness.c; a registry hive that is unloaded with its
                                last key, exntos_unloadkey.c; another 8.3 name for a file,
                                exntos_shortname.c;
                                event tracing and WMI for drivers,
                                exntos_trace.c, exntos_wmiquery.c; what Windows XP's drivers tell
                                WMI and Windows 2000's do not: a disk's health, exntos_diskwmi.c,
                                a network adapter's settings, exntos_ndiswmi.c, the machine,
                                exntos_machinewmi.c, a keyboard's type, exntos_keyboardwmi.c,
                                a USB device's firmware revision, exntos_usbwmi.c
                                (exntos_wmilib.c: what they share); build/ntoskrnl.def
                                names the kernel exports
                                it uses; exntos_cookie.c, SharedUserData->Cookie)
  modules/exspoof/              ExSpoof.exe, the per-process launcher (exspoof.c), and which Windows
                                a program or package needs: exspoof_choice.c, by the header, the
                                imports and the libraries beside it (exspoof_needs.c), the table of
                                newer functions (exspoof_newerfunctions.c, generated by
                                tools/newer_windows_functions.py), a package's launch conditions
                                (exspoof_package.c)
  modules/exspoofgui/           ExSpoofGui.exe: the window (exspoofgui.c) and "Run as newer NT"
                                (exspoofgui_newer.c): the program watched (exspoofgui_watch.c, its
                                processes: exspoofgui_tree.c), its message understood
                                (exspoofgui_refusal.c)
  modules/exwerfault/           ExWerFault.exe, the AeDebug crash handler: a crashed program's
                                recovery callback run in it (exwerfault_recovery.c, with Vista's
                                progress window), the crash handed on as Windows 2000 was set to
                                handle it (exwerfault_handover.c: the previous debugger, or
                                Windows 2000's own "Application Error" message), the restart
                                (exwerfault_restart.c)
  modules/exsvcauth/            ExW2kSvc.dll, the LSA package for LocalService / NetworkService
  modules/exsvchost/, exsvcacctd/  the service-account host service (which also keeps XP's
                                memory-condition events, exsvchost_memcond.c, XP's
                                kill-on-job-close, exsvchost_jobclose.c, and XP's Network
                                Location Awareness service, exsvchost_nla.c, watches the WMI
                                provider host, exsvchost_wmihost.c, gives trace sessions
                                their next file, exsvchost_tracefiles.c, finds system DLLs
                                that Windows has replaced, exsvchost_systemdlls.c, and keeps XP's
                                idle tasks, exsvchost_idletasks.c, and its boot status file,
                                exsvchost_bootstatus.c; exsvchost_pipe.c: how programs ask it)
                                and preparer
  modules/exwsock/exwsock_nla.c, exwsock_nsquery.c  Windows XP's NLA name space provider and
                                WSANSPIoctl over Windows 2000's name space queries (include/exnla.h:
                                the provider's and the service's shared protocol)
  modules/exsetupgui/           ExWrapperSetup.exe - the installer/uninstaller;
                                the machine's own system DLLs augmented at install time:
                                exaugment.c applies the recipe of export-table edits to a DLL,
                                excatalog.c lays out the certificates and the signed WFP catalog,
                                exlocaltrust.c makes this installation's keys and signatures with
                                CryptoAPI (DEFERRED_LOWLEVEL.md, "the shipped system DLLs carried
                                one language ..."), exwfpverdict.c asks what Windows File
                                Protection thinks of a file; Section 10r of exwrapsetup.c follows
                                Windows (/follow); exoidinfo.c registers Windows XP SP3's SHA-2
                                entries in crypt32's algorithm table (CryptRegisterOIDInfo);
                                exnlareg.c registers Windows XP's NLA name space provider
  modules/exwmiutils/           wbem\wmiutils.dll - XP's WMI object path parser (exwmiutils_path.c)
                                and WQL query parser (exwmiutils_query.c), an in-process COM server
  modules/exwbem/               wbem\ExWbem.dll - WMI's locator class (CLSID_WbemLocator) with
                                Windows XP's connection flags around Windows 2000's wbemprox.dll,
                                an in-process COM server; Windows XP's proxy of a namespace
                                (exwbem_namespace.c), the service's sinks that go through it
                                (exwbem_sinks.c) and the event system's proxy (exwbem_filters.c), their
                                common part (exwbem_proxy.c); queries with LIKE, read (exwbem_query.c),
                                decided (exwbem_condition.c), their answers without what was not asked
                                for (exwbem_select.c) and on their way to the program
                                (exwbem_answers.c), and inside the service's event system
                                (exwbem_eventsystem.c), where events get their time
                                (exwbem_eventtime.c, exwbem_eventclasses.c) and go only to whom they
                                may (exwbem_eventaccess.c, exwbem_maker.c), what is known of each
                                filter (exwbem_filternotes.c) and its events while a provider has
                                still to be asked (exwbem_keptevents.c); who begins to listen
                                (exwbem_subsystem.c) and whether he may (exwbem_admission.c);
                                programs' calls as they arrive in the service (exwbem_calls.c): who
                                is refused learns it from the call, and LIKE from another computer;
                                filters get the events of another
                                namespace (exwbem_farevents.c), with what such a filter is for a
                                program (exwbem_filterobjects.c, exwbem_wider.c;
                                exwbem_subscription.h: how what Windows XP's has more is kept); a
                                class of events such a program makes goes to the service as that
                                knows it (exwbem_writtenclass.c); a request the service's core puts
                                into its queue twice (exwbem_requestqueue.c); the
                                service asks for a provider
                                (exwbem_loading.c), and what it holds in its place counts,
                                suspends and unloads (exwbem_loaded.c), as classes
                                (exwbem_aboutproviders.c) and events (exwbem_providerevents.c,
                                exwbem_selfevents.c); objects as text (exwbem_text.c); when
                                the formatted performance classes are due (exwbem_performance.c); the
                                folder of WMI's logs as Windows XP's programs read it
                                (exwbem_logfolder.c); a
                                program's own provider registered (exwbem_registrar.c, with
                                exwmiprv_provider.c, _answers.c, _events.c and _sinksecurity.c of
                                modules/exwmiprv),
                                and who asks it (exwbem_requester.c)
  modules/exncobjapi/           ncobjapi.dll - WMI events of programs without COM: the functions
                                (exncobjapi.c), an event's values in one block (_data.c), the
                                connection and its thread (_source.c), whether WMI runs (_wmi.c);
                                include/exwmipipe.h: the pipe between it and ExWmiPrv.exe
  modules/exwmicookr/           wbem\wmicookr.dll - the formatted performance classes: the provider
                                (exwmicookr.c), a class's counters (_class.c), a refresher
                                (_refresher.c), the classes made of the raw ones (_maker.c);
                                include/exwmiperf.h: the interfaces of WMI's performance data
  modules/exwmiprv/             wbem\ExWmiPrv.exe - the host of Windows XP's WMI providers (exwmiprv.h
                                says which file has what), with providers of its own: for drivers'
                                methods (exwmiprv_drivers.c), for the programs that have a provider
                                (exwmiprv_clients.c, _requester.c, _decoupled.c) and for their events
                                (_listeners.c, _pipes.c, _eventdata.c), and who may listen to them
                                (_admission.c); for the providers Windows XP
                                runs inside its service (_insidewmi.c), WMI's objects by their memory
                                (_objects.c) and those of other computers, looked through before
                                they are read (_received.c, _objectblock.c); the end of the WMI service
                                (_service.c) and of a host (_revive.c); the classes for what
                                ExNtos.sys has added to drivers (xpdrivers.mof), for the events in
                                trace files (xptrace.mof), for programs' providers (xpdecoupled.mof),
                                for the service controller's events (xpservices.mof);
                                include/exwmi.h: WMI's interfaces; include/exwmiclient.h,
                                core/exwmiclient.c: WMI asked in a few calls;
                                include/exwmidecoupled.h: how a program finds the host
  build/*.sh                    the build pipeline (see "Building")
  build/sysdlls.recipe          the system-DLL recipe the package carries (tools/sysdll_recipe.py)
  build/msi45_redist/,          Microsoft-binary inputs of the package (not in git;
  build/xp_winsxs/,               PLACEHOLDER.txt in each); build/sysrepl_rollup1/ (the same) is
  build/xp_system/                needed only to change the recipe
  dist/ExWrapperSetup/          the assembled installer package; build/assemble_package.sh makes it
                                (not in git: it holds Microsoft's files)
  test/comptest.c               comparative test harness (W2K-shim vs XP-native)
  test/result_w2k.txt, _xp.txt  captured runs on both systems (identical verdicts)
  test/aesprovtest.c            on-target known-answer test of the PROV_RSA_AES provider
  test/oleauti8test.c           the comparative test of 64-bit integer OLE Automation (VT_I8/VT_UI8,
                                SetOaNoCache): every case through Windows XP's own oleaut32 (loaded as
                                XPOLEAUT.DLL, test lab only) and through ExWrapper's, in one process
  test/wmiutilstest.c,          the comparative test of the WMI path and query parsers: the same
  test/wmiutils_cases.txt,        program runs the case script against XP's wmiutils.dll and ours
  test/wmiutils_xp_reference.txt  (on Windows 2000, and on the host); XP's report is the reference
  test/host/                    host test suites (crypto, AES provider, BCrypt, MOF renderer,
                                Side-by-Side, image version reader, WMI path/query parsers) under
                                ASan/UBSan, checked against Python reference implementations or
                                Windows XP's own recorded behaviour; pe_emulator.py runs a 32-bit
                                DLL's exports in the Unicorn emulator, so
                                excrypt_strings_hosttest.py holds the shipped ExCrypt.dll to
                                Windows XP's own crypt32.dll case by case (pip install unicorn);
                                exaugment_hosttest.py holds the installer's DLL augmenter to the
                                build's augmented system DLLs, excatalog_hosttest.py its catalog
                                builder to reference_catalog.py (byte-identical catalogs, every
                                member found by a transcript of Windows 2000's own search) and
                                exlocaltrust_hosttest.py its CryptoAPI glue (over a stand-in
                                with Windows 2000's blob formats); exsvcauth_hosttest.py holds
                                the LSA package-list editing (install and uninstall) to its
                                exact inverse over a stand-in registry value,
                                exsvcauth_sessions_hosttest.py many logons of the service accounts
                                at once to one logon session in a model of the LSA, and
                                exadvapi_serviceaccounts_hosttest.py their services' settings to
                                Windows XP's rules;
                                exole_storage_hosttest.py holds ExOle's StgCreateStorageEx /
                                StgOpenStorageEx checks to Windows XP's own ole32 routines;
                                exspool_hosttest.py holds ExSpool's IsValidDevmodeW/A to Windows
                                XP's own winspool.drv (result, last error, buffer);
                                exversion_hosttest.py holds Windows XP's VerifyVersionInfo rules
                                to XP's ntdll and the shipped ExVersion.dll to XP's and Windows
                                2000's kernel32 (every answer kind, the module policy)
  test/officesmoke.c            on-target start-up test of the installed Office applications
  diagnostics/OFFDOC.src.vbs    document round trips through the Office applications' automation
                                (Word, Excel, Access, Publisher: create, save in the 2010 and
                                97-2003 formats and as PDF, reopen, quit; an Excel chart)
  test/stgoptstest.c            on-target test of Windows XP's STGOPTIONS version 2 (ExOle), the
                                same verdicts on Windows XP and on Windows 2000 + ExWrapper
  test/xpnamestest.c            on-target test of Windows XP's names for comctl32's and shell32's
                                ordinal-only functions (SetWindowSubclass, DPA/DSA, MRU lists,
                                SHRestricted): each name at its ordinal's address, the functions at
                                work; the same answers on Windows XP and on Windows 2000 + ExWrapper
  test/devmodetest.c            on-target test of Windows XP's IsValidDevmodeW/A (ExSpool), the
                                same verdicts on Windows XP and on Windows 2000 + ExWrapper
  test/versiontest.c,           on-target test of ExVersion: the program and a product-11 DLL get
  test/versionprobe*.c            Windows 2000's own answers, a product-14 DLL (the Office 2010
                                family's) Windows XP SP3's; MSO.DLL, GROOVEEX.DLL and Simple MAPI
                                in a program that is not Office; with /given every module
  test/adssdtest.c              on-target test of Windows XP's activeds #29/#30 (ExAds): ADSI
                                objects to binary security descriptors and back, each result's
                                hash compared with Windows XP SP3's (test/adssd_xp.h)
  test/procfeaturetest.c        on-target test of the processor features Windows XP's kernel
                                reports (IsProcessorFeaturePresent against XP's CPUID rule, SSE2
                                at work, XMM registers kept across thread switches)
  test/fastcalltest.c           on-target test of Windows XP's fast system calls: ntdll's
                                KiFastSystemCall block (XP's bytes), SharedUserData's SystemCall
                                / SystemCallReturn, services entered with XP's stub through each
                                entry, the same on every processor in turn (the thread pinned
                                there), threads spread over the processors at once, a debugger
                                stepping through SYSENTER on each processor
  test/waitalltest.c            on-target test of a satisfied wait for all objects: Windows XP's
                                WAIT_OBJECT_0 / WAIT_ABANDONED_0 through kernel32, user32's
                                MsgWait and ntdll's own call; every other answer unchanged
  test/launchtrace.c            LTRACE.EXE, a small user-mode debugger that records how a program
                                starts and runs (DLL loads and unloads, exceptions, debug strings,
                                every thread's stack at its time limit), the same on Windows 2000
                                and Windows XP: how Steam's start was compared line for line. At
                                the time limit each process is frozen whole and every thread is
                                reported with its name (SetThreadName), its processor time and
                                what it waits for: the objects of its wait (type, state, how many
                                threads wait on each), or a critical section with its owner, its
                                counts and its lock event; /locks adds the history of each such
                                section (its contended waits, wake-ups and hand-offs, recorded
                                by the traced process itself), interleaved with every call any
                                other code made on its lock event (waits, sets, resets, closes,
                                duplicates, I/O requests given the event) and the caller's stack
  test/connectextest.c,         on-target tests of what the last Windows XP Steam client needs,
  test/tcptabletest.c,            each with the same values on Windows XP SP3 and on Windows 2000
  test/rawinputtest.c,            + ExWrapper: ConnectEx / DisconnectEx in the TCP/IP provider,
  test/adaptersaddrtest.c,        the TCP/UDP owner tables, raw input and
  test/addrinfotest.c,            GetLayeredWindowAttributes, GetAdaptersAddresses, getaddrinfo /
  test/xplookupstest.c,           getnameinfo, the Windows XP functions Steam looks up at run time
  test/wmiflagstest.c             (hid.dll's reports, the token, DEP and performance functions,
                                CancelIPChangeNotify), and WMI's locator with Windows XP's
                                connection flags (ExWbem; with /timeout, the bounded wait)
  test/rawpointertest.c         on-target test of the mice's own records raw input is made of
                                (ExNtos.sys's requests of include/expointer.h): every mouse
                                watched and named as the raw input API names it, wrong requests,
                                any position, many listeners, registrations and threads at once
                                ("stress SECONDS": for longer, with Driver Verifier)
  test/idesearchtest.c          on-target test of Windows XP's quick search for IDE drives
                                (ExNtos.sys, atapi.sys): every channel searched and timed with
                                and without the learned time limit, the drives compared, and
                                ("IDESRCHT SECONDS") searches while two threads compare files
  test/servicejointest.c        on-target test of the service controller that serves programs while
                                Windows starts (ExAdvapi's part of services.exe): "SVCJOIN
                                /install", a restart, "SVCJOIN". One of its services keeps the
                                automatic start from ending while another asks for the rest, from
                                six threads at once; its model on the build host, with the
                                module's own source, is test/host/exadvapi_servicestart_hosttest.py
  test/xptracetest.c,           on-target test of Windows XP's event tracing and WMI functions
  test/xptracetest.h,             (XPTRACE.EXE and XPTRACE.SYS, on Windows XP and on Windows 2000
  test/xptracetest_driver.c       + ExWrapper): "/events" messages and events written and read
                                back, "/reader" files merged, the buffer functions, the cursor,
                                "/live" a session read while it runs, in two processes, "/stress"
                                eight threads at once, "/driver" the kernel's routines, "/wmi" the
                                WMI routines of a driver and of a program; the driver's code
                                against the files of all eight Windows 2000 kernels on the build
                                host is test/host/exntos_trace_hosttest.py
  test/xpcontrolcodestest.c,    on-target test of Windows XP's device control codes (XPCODES.EXE,
  test/xpcontrolcodestest.h,      on Windows XP and on Windows 2000 + ExWrapper): "/disk",
  test/xpcontrolcodestest_*.c     "/volume", "/hotplug", "/cdrom", "/mount", "/ata", "/usb", "/network",
                                "/security", "/dynamic" for volumes on dynamic disks; "/write DISK",
                                "/appear DISK" and the DISK behind "/mount" and "/ata" are for a disk
                                nobody needs, "/stress SECONDS" asks everything at once; the
                                partition table code on the build host is
                                test/host/exntos_partition_hosttest.py, the dynamic disks' database
                                test/host/exntos_ldm_hosttest.py
  test/xppaneltest.c,           on-target test of the brightness of a notebook's panel (XPPANEL.EXE,
  test/xppaneltest.h,             on Windows XP and on Windows 2000 + ExWrapper): \\.\LCD and its three
  test/xppaneltest_display.c,     codes, against the panel itself (XPPNLK.SYS asks it); "install",
  test/xppaneltest_probe.c,       "restarted", "stress SECONDS", "none" on a machine without a panel; the
  test/xppaneltest.asl            virtual machine's panel, mains adapter and battery are the ACPI table
                                xppaneltest.asl, XPPNLD.SYS its display adapter's driver
  test/xpwmiclassestest.c,      on-target test of Windows XP's WMI classes (XPWMIC.EXE, on Windows XP
  test/xpwmiclassestest.h,        and on Windows 2000 + ExWrapper): "/classes", "/values" against the
  test/xpwmiclassestest_*.c,      system's own functions, "/strings", "/users" as another user,
  test/xpwmiscripttest.vbs        "/methods", "/events", "/consumers", "/triggers", "/performance",
                                "/drivers" against the disks themselves, "/machine" against the
                                firmware's tables, "/network" with a wireless adapter of the test's
                                own (XPWLANT.SYS, test/xpwirelesstest_driver.c), "/decoupled" with
                                programs that have a provider (xpwmiclassestest_program.c), "/nocom"
                                events through ncobjapi.dll (on Windows XP run as the system), also of
                                programs that do not keep to the rules (xpwmiclassestest_pipe.c),
                                "/services" what the service controller says, "/like" queries with
                                LIKE, "/sessions" event tracing's sessions as objects, "/providers"
                                the providers WMI has loaded, "/eventsystem" what it tells about who
                                listens, "/decoupled guard" and "/nocom guard" only who may listen,
                                "/filters" and "/times" permanent
                                subscriptions and events as Windows XP has them, "/scenarios" and
                                "/forwarding" the consumers of root\subscription, "/blocks" every
                                class and many objects as blocks for another computer, "/again" a
                                provider that fails while many programs ask (XPWMICF.DLL,
                                test/xpwmiclassestest_failingprovider.c), "/changes"
                                and "/decoupled changing" events while classes come and go, "/dns",
                                "/stress SECONDS"; the scripting objects in VBScript; an
                                event's way from the program to WMI on the build host is
                                test/host/exwmiprv_eventdata_hosttest.py, the service controller's
                                part test/host/exadvapi_serviceevents_hosttest.py, a query with LIKE
                                test/host/exwbem_query_hosttest.py and _eventsystem_hosttest.py, a
                                filter for another namespace _farevents_hosttest.py, events while a
                                provider is asked _keptevents_hosttest.py, requests put into the
                                service's queue twice _requestqueue_hosttest.py, classes of events
                                a program writes _writtenclass_hosttest.py, an event's time
                                _eventtime_hosttest.py, WMI's events about itself
                                _selfevents_hosttest.py, a sink's security
                                exwmiprv_sinksecurity_hosttest.py, the way of the events to the
                                service exwmiprv_filterproxy_hosttest.py, objects made to do harm
                                exwmiprv_objectblock_hosttest.py, the folder of WMI's logs
                                exwbem_logfolder_hosttest.py
  test/xpwmicommandtest.vbs     on-target test of Windows XP's command wmic (on Windows XP and on
                                Windows 2000 + ExWrapper): every output format, every alias with the
                                number of objects it is to find, methods, files, commands through a
                                pipe, wrong input, many at the same time; "/server:NAME" asks all of
                                it of another computer
  test/msxmltest.vbs            on-target test of MSXML 6.0 and MSXML 3.0 (on Windows XP SP3 and on
                                Windows 2000 + ExWrapper): what Office 2010 asks for, every class,
                                encodings, errors and their words, XPath, style sheets, schemas, the
                                reader and writer, the way to a server, many and big documents
  test/filetrusttest.c          on-target test of Windows File Protection (FILETRST.EXE): its own
                                question about every protected file of the machine, ExWrapper's by
                                the install record; "/damage" overwrites some of them and waits
                                until Windows has put them right again
  test/packageversiontest.c,    on-target test of Windows Installer following the program (PKGVER.EXE
  test/packageversion/            with the packages build_packages.py makes): installed, repaired,
                                changed with dialogs, upgraded and removed by a program with a layer,
                                a remembered one, ExSpoof, one run as newer NT, two at once and
                                nobody in particular;
                                "/restart" a package that restarts Windows in the middle,
                                "/conditions" 20000 conditions against MsiEvaluateCondition; the parts
                                on the build host are test/host/exmsi_transform_hosttest.py and
                                exmsi_condition_hosttest.py
  test/newernttest.c            on-target test of "Run as newer NT" (NEWERNT.EXE, which plays the user;
                                NEWERNTC.EXE is the same source without user32): programs made for
                                each Windows from NT 4.0 to 10, with a newer import, what they
                                start, through a batch file, too; programs that refuse, once, twice, in
                                another language, unpacked by another one; the ones nothing may be
                                asked about; damaged and 64-bit ones; the menu's entries, used
                                through the shell; remembered programs. The parts on the build
                                host are test/host/exspoof_needs_hosttest.py (real programs read a
                                second time with pefile: EXSPOOF_NEEDS_SAMPLES),
                                exspoofgui_refusal_hosttest.py (messages in thirty languages) and
                                exspoofgui_tree_hosttest.py
  test/acctnametest.c           on-target test of the names of the service accounts, and of
                                LsaLookupNames2 (ACCTNAME.EXE, on Windows XP and on Windows 2000 +
                                ExWrapper; "/server COMPUTER NAME" asks another computer); its way to
                                newer and older servers on the build host is
                                test/host/exadvapi_lookupnames_hosttest.py
  test/xpwmiremotetest.vbs      on-target test of the WMI of another computer: queries with LIKE,
                                objects, a program started there, its event, an asynchronous query;
                                between Windows 2000 with and without ExWrapper and Windows XP
  test/serviceaccounttest.c     on-target test of services that run as LocalService and
                                NetworkService (SVCACCT.EXE, on Windows XP and on Windows 2000 +
                                ExWrapper), as an installer handles them: made, changed, read and
                                started under every name of the accounts, two of an account at once,
                                LogonUser; "/stress SECONDS" all of it at the same time
  test/manyappstest.c           on-target test with every program of the Start menu at the same time
                                (MANYAPPS.EXE): all are started at once, some closed, others and the
                                same ones opened again, all closed; every window has to answer, no
                                program may end with an error, and the kernel's memory and handles
                                have to come back
  test/traceendingtest.c        on-target test of programs that end while they are registered as
                                providers of event traces, and of one that listens to WMI and does
                                not answer (TRACEEND.EXE with TRACEEND.DLL): nobody waits for them,
                                nothing is lost; the service's side on the build host is
                                test/host/exadvapi_wmidelivery_hosttest.py
  test/guardedcalltest.c        on-target test of ExCore's guarded calls (GUARDT.EXE): every kind of
                                exception, the frames in between, guards in guards, filters
  test/jobclosetest.c           on-target test of Windows XP's JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
                                (ExKernel + ExSvcHost; Chromium's sandbox, Steam's web helper):
                                the flag set, reported and refused as XP does, a job's processes
                                ended when its last handle is closed or its owner is ended
  test/certsha2test.c           on-target test of Windows XP SP3's SHA-2 certificate signatures
                                in crypt32 (the installer's OID entries + ExAdvapi's PROV_RSA_AES;
                                Steam's browser judges every secure page this way): the OID table,
                                both signature functions, damaged signature and wrong key refused,
                                the hashes, a chain and the SSL policy, for SHA-1/256/384/512 --
                                test certificates in test/certsha2_data.h, made by
                                test/host/make_sha2_test_certs.py (public data only)
  test/nlatest.c                on-target test of Windows XP's Network Location Awareness name
                                space through Winsock 2 (ExWsock's provider, WSANSPIoctl, the
                                ExSvcHost service; Steam's browser asks it whether there is a
                                network): XP's errors, the networks as XP names them with XP's
                                sizes and blobs, notifications by event, APC, completion port and
                                window message, friendly names reported added, changed, deleted
  test/layerinheritancetest.c   on-target test of Windows XP's compatibility layers handed down
                                in __COMPAT_LAYER (LAYERINH.EXE, and LAYERCON.EXE without user32):
                                children, ANSI and Unicode blocks, the '!' and '#' flags, system
                                and Windows-directory programs, cmd.exe, a layer saved by long
                                path -- the same answers on Windows XP SP3 and Windows 2000
  test/xpkexportstest*.c        XPKTEST.SYS / XPKTEST.EXE: Windows XP's kernel exports that
                                ExNtos.sys publishes, called by a driver built for Windows XP; the
                                tables they are in, read by hand as VirtualBox's drivers read them
                                (on the build host, with Windows 2000's kernels, HALs and libraries:
                                test/host/exntos_exporttable_hosttest.py)
  test/devicerestarttest*.c     DEVREST.SYS / DEVREST.EXE: a device whose driver reports a
                                failure, started again as on Windows XP (ExNtos.sys)
  test/usbmsdescriptorstest.*   MSDESC.EXE: USB devices that say themselves which driver they are
                                for, by Microsoft's descriptors (ExNtos.sys). Its devices are a
                                program outside the machine, harness/usb_test_devices.py (on the
                                build host: test/host/exntos_usbmsdescriptors_hosttest.py)
  test/drivermodelstest.c       on-target test of the models section an INF has for Windows XP,
                                text and compiled, and of SetupDiGetActualSectionToInstallEx
                                (ExSetup; on the build host: test/host/infmodels_hosttest.py)
  test/sddltexttest.c           on-target test of security descriptors as text, both ways, with
                                Windows XP SP3's answers (test/sddltexttest_answers.h)
  test/usernametest.c           on-target test of GetUserName, GetUserNameEx and SSPI in threads that
                                act for a client at each level (ExAdvapi)
  test/modulereftest.c          on-target test of references to DLLs (GetModuleHandleEx, LdrAddRefDll)
                                and of DLLs that come and go while other threads use the loader
                                (ExKernel, ExNtdll; on the build host: test/host/
                                excore_redirect_hosttest.py and exsxs_hosttest.py)
  test/testkit.h                what the tests below have in common: output, verdicts, helpers
  test/hiveunloadtest.c         on-target test of NtUnloadKeyEx (ExNtdll, ExNtos.sys)
  test/shortnametest.c          on-target test of SetFileShortName (ExKernel, ExNtos.sys)
  test/xpbasefunctionstest*.c   XPBASEFN.EXE and CALLOUT.DLL: the boot status file, statuses as
                                errors, the loader's callouts, the environment, the application
                                compatibility cache (ExNtdll, ExKernel, ExSvcHost)
  test/xpcredentialtest.c       on-target test of Windows XP's stored credentials (ExAdvapi)
  test/saferpolicytest.c        on-target test of the software restriction policies (ExAdvapi)
  test/idletasktest.c           on-target test of idle tasks (ExAdvapi, ExSvcHost); with IDLE it
                                waits for the computer to be idle
  test/dnsconfigtest.c          on-target test of the DNS client's configuration (ExDnsapi)
  test/autoplaytest.c           on-target test of programs that refuse AutoPlay (ExShell, in
                                Explorer); with DISC for real discs
  test/consolenotificationtest.c  on-target test of winsta's console notifications and its
                                functions for Remote Assistance (ExUser, ExAdvapi)
  test/servicehosttest*.c       SVCHTEST.EXE and its two service DLLs: a group of services of its
                                own in Windows' svchost.exe, run by Windows XP's rules (ExAdvapi)
  test/imageliststest.c         on-target test of image lists for both libraries of common controls
                                in one program (ExComctl)
  test/processendtest.c         PENDTEST.EXE, PENDTEST.DLL: a program that ends while one of its
                                threads holds a lock of ExWrapper's (ExCore)
  test/infregistertest.c        INFREGT.EXE, INFREGT.DLL: the modules an INF section registers and
                                unregisters, and the callback that is told (ExSetup)
  test/driverpolicytest.c       on-target test of packages signed for the Windows a setup program
                                was given, there and afterwards (ExTrust)
  test/shellitemstest.c         on-target test of shell32's 747, 748 and 750 (ExShell)
  test/delegatefoldertest.c     on-target test of shell extensions whose items stand in My Computer (ExShell)
  test/rpccallertest.c          on-target test of RpcServerInqCallAttributesW and A: an RPC server
                                asks who calls it, locally and over TCP (ExRpcrt4)
  test/*.c                      the smaller on-target probes and tools used during bring-up
  tools/*.py                    PE fix-ups, export forwarding/augmentation (augment_sysrepl_office.py:
                                the Office 2010 applications' forwarders), FAT helpers,
                                xp_winsxs_payload.py (XP SP3 GDI+ assemblies from the user's media),
                                xp_system_payload.py (XP SP3's msvcp60.dll, faultrep.dll, dwwin.exe,
                                dumprep.exe, credui.dll from the user's media),
                                tabletpc_payload.py (InkBall and the Tablet PC ink platform from
                                the user's Tablet PC Edition 2005 Disc 2),
                                xp_programs_payload.py (MSConfig and Windows XP's games from the
                                user's Windows XP SP3 media),
                                xp_wmi_payload.py (Windows XP's WMI providers, class files, wmic
                                and scripting library, the same way),
                                sysdll_recipe.py (the augmented system DLLs as a recipe of
                                export-table edits: forwarders, redirects, ordinal-only aliases
                                and names for ordinal-only functions),
                                draw_shell_icons.py (ExWrapper's own pictures for icons that
                                only Windows XP's shell32.dll has),
                                message_table.py (a module's event texts in every language as a
                                message table: modules/exadvapi/exadvapi_messages.txt)
  delta/*.missing.txt           per-DLL lists of XP functions missing from W2K
  harness/                      QEMU test lab: unattended W2K/XP installs, data-disk builder,
                                installer-based acceptance run (see harness/INSTALL_NOTES.md),
                                uninstall check (run-uninstall-check.sh: uninstall, restart,
                                check inside Windows and offline in the image)
  diagnostics/                  in-guest test batches (GINST, GOFFAES3, CLEANUP, ...), capture
                                scripts and investigation logs (e.g. FINDINGS_25004.md)
  HANDOFF/STATUS.md             session-to-session status and run procedure
```
