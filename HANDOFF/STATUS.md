# Office 2010 on Windows 2000 — Session Handoff & Live Status

**Purpose of this folder:** a self-contained record of the Office-2010-on-W2K effort so any
later session can continue without re-deriving anything. This file is the index; it is kept
current as work proceeds. The deep per-mechanism detail lives in `../DEFERRED_LOWLEVEL.md`;
the user-facing overview in `../README.md`.

Last updated: 2026-12-22 (session in progress; the .NET Framework's needs from Windows XP: the kernel exports Windows XP's http.sys imports and the memory condition events it opens -- ExNtos.sys --, so Windows XP's own HTTP Server API (httpapi.dll and http.sys from the user's XP media) runs, its configuration store created with its service; wintrust's catalog removal (ExTrust, new module); rpcrt4's RpcServerUnregisterIfEx over Windows 2000's own RPC runtime; advapi32's LogonUserExW / A as Windows XP's code; ExCompat's kernel image version for presented installers; .NET 2.0 SP1 and 4.0 install and run, 3.0 installs; Windows Installer 4.5's own messages found where msi.dll's MUI loader looks -- the .NET 4 setup's restart question answered; AddPrinterDriverEx's APD_COPY_FROM_DIRECTORY and the x64 print environment for the XPS Document Writer; msvcrt's _set_SSE2_enable and Windows XP's SSE2 math routines; WPF 3.0 and 4.0 run: the service accounts by name for the RPC runtime, Windows XP's per-user system parameters, Windows XP's Text Services Framework; the XPS Document Writer prints -- the module policy names a product by its build (ExCompatCfg /preset xpsep); the logon measured again and profiled; Windows XP's SaferComputeTokenFromLevel and NtCompareTokens -- Windows Installer 4.5's EXE custom actions run, and with them WF 3.0's performance counters; WCF and WF run on .NET 3.0 and 4.0.)

---

## 1. GOAL

Microsoft Office 2010 Professional Plus, **fully installed and activatable** on augmented
Windows 2000 (SP4 + Update Rollup 1), permanently, through clean installer-driven mechanisms.
Hard rules (from the user, non-negotiable):

- **No binary patching** of any installer or OS binary on disk. Implement through
  in-memory IAT/GetProcAddress-slot redirection, registry, and file staging only.
- **No stubs / no fake success.** Implement missing functionality for real, the way XP has it.
- **All W2K locales.** Never hardcode localized strings or paths. The Windows directory may be
  `WINNT` or `Windows`; the system drive is not always `C:`. Derive at runtime
  (`%SystemRoot%`, `GetWindowsDirectory`, `SHGetFolderPath`, …).
- **Production-quality, self-documenting code:** clear names, thorough comments for future
  developers. Review existing code before adding new.
- **Keep docs current** (README.md, DEFERRED_LOWLEVEL.md, and this folder).

---

## 2. STATUS SUMMARY

| Blocker | State |
|---|---|
| **Windows Vista's synchronization primitives (SRW locks, condition variables, InitOnce) and Create*Ex** | **DONE (2026-12-17).** Vista SP2's own ntdll code, ported instruction by instruction with Microsoft's symbols (`modules/exntdll/exntdll_vistasync.c`), parking on a per-process keyed event built on A1's engine; kernel32's halves (Sleep*, InitOnce*, CreateEventEx & co.) in ExKernel (`exkernel_vistasync.c`, `exkernel_createex.c`). Compared with Vista's own ntdll in the CPU emulator over 10,938 states: identical. On Windows 2000: VISTASYN 20 of 20 on two processors and one. ExCore/ExNtdll/ExKernel pinned for the process (the W2K loader's uncounted import; mobsync crash at logoff fixed). DEFERRED_LOWLEVEL.md A16, B19. |
| **Windows Vista's locale names, named-locale functions and preferred UI languages** | **DONE (2026-12-17).** LocaleNameToLCID, LCIDToLocaleName, IsValidLocaleName, Get{User,System}DefaultLocaleName, ResolveLocaleName, EnumSystemLocalesEx, GetLocaleInfoEx, GetCalendarInfoEx, CompareStringEx, LCMapStringEx, Get{Date,Time,Number,Currency}FormatEx, GetNLSVersion(Ex), Get{User,System,Thread}PreferredUILanguages, SetThreadPreferredUILanguages (`modules/exnls/exnls_names.c`, `exnls_namedex.c`, `exnls_uilang.c`): a name becomes the LCID Vista gives it and Windows 2000's own locale engine answers, with Vista's checks in Vista's order (Vista SP2's kernel32 and ntdll read with Microsoft's symbols); Vista SP2's data (`exnls_vista_locales.c`, from its locale.nls) for the names, the neutral languages and the types Windows 2000 has no field for, which GetLocaleInfo / GetCalendarInfo now answer for every locale. Host test 2064 checks; VISTANLS 10 of 10 on one processor (126 of 126 Windows 2000 locales named). **FindNLSString / FindNLSStringEx DONE (2026-12-21)**: Vista SP2's search code over Windows 2000's own sort tables (`exnls_findnls.c`, `exnls_sorttables.c`), 77,953 searches in 27 locales identical to Vista's code in the CPU emulator; VISTANLS 11 of 11 on one and two processors. **The linguistic flags of CompareStringEx / LCMapStringEx DONE (2026-12-21)**: Vista's flag checks (`exnls_linguistic.c`); LINGUISTIC_IGNORECASE / LINGUISTIC_IGNOREDIACRITIC through ports of Vista SP2's LongCompareStringW (`exnls_compare.c`) and MapSortKey (`exnls_sortkey.c`) over the same tables; NORM_LINGUISTIC_CASING sorting with the locale's own sort (Windows 2000 has no Turkish / Azeri variant); 140,000 comparisons, 504,344 sort keys and 140,000 flag checks in 28 locales identical to Vista's code in the CPU emulator (the Vietnamese expansions where Vista reads past its buffer held to consistency instead), fourteen mutants caught; VISTANLS 12 of 12. **CompareStringOrdinal, EnumDateFormatsExEx, EnumTimeFormatsEx, EnumCalendarInfoExEx DONE (2026-12-21)** (`exnls_ordinal.c`, `exnls_enumex.c`): Vista's ordinal comparison with Windows 2000's own upper case (20,000 cases identical to Vista's code in the CPU emulator), Windows 2000's enumerations by name with the caller's lParam; VISTANLS 14 of 14 on one and two processors. **GetDurationFormat / GetDurationFormatEx DONE (2026-12-21)** (`exnls_duration.c`): Vista's duration pictures, 86,347 calls identical to Vista's code in the CPU emulator; VISTANLS 15 of 15 and NLSINV 6 of 6 on one and two processors. Not yet: GetUILanguageInfo, GetStringScripts / VerifyScripts, the IDN and normalization functions, Vista's calendar arithmetic. |
| **Windows Vista's application recovery and restart** | **DONE (2026-12-21).** RegisterApplicationRecoveryCallback, UnregisterApplicationRecoveryCallback, GetApplicationRecoveryCallback, ApplicationRecoveryInProgress, ApplicationRecoveryFinished, RegisterApplicationRestart, UnregisterApplicationRestart, GetApplicationRestartSettings, WerpInitiateRemoteRecovery: Vista SP2's kernel32 code (`modules/exkernel/exkernel_apprecovery.c`, `include/exwer.h`), the 0x10C8-byte block behind PEB offset 0x230 under Windows 2000's own PEB lock, the callback encoded with the machine's cookie (SharedUserData->Cookie, set by ExNtos.sys: `exntos_cookie.c`, A17). ExWerFault.exe (`modules/exwerfault/`), the AeDebug crash handler the installer sets (and the uninstaller takes back), runs the program's callback with Vista's progress window, hands the crash to the debugger set before (Dr. Watson) or shows Windows 2000's own "Application Error" message, and restarts the program as Vista does. WERTEST 8 of 8 on one and two processors (DEFERRED_LOWLEVEL.md B21). Not yet: restart after a hang, Restart Manager restarts, WerRegisterFile and the other error-report additions. |
| **Windows XP's kernel32 functions ExKernel implemented but kernel32 did not export** | **DONE (2026-12-21).** All 33 compared with Windows XP SP3's code (kernel32 5.1.2600.5512 and ntdll, with Microsoft's symbols), the ones that answered otherwise written again as XP's, then exported by the augmented kernel32 with EnumSystemGeoID (34 new exports, forwarders 950-983): CheckNameLegalDOS8Dot3W / A (XP's code over ntdll's RtlIsNameLegalDOS8Dot3, the OEM code page), DebugBreakProcess (XP's over ntdll's DbgUiIssueRemoteBreakin, ExNtdll, and DbgUiRemoteBreakin, a routine of the augmented ntdll that breaks in only when a debugger will see it, swallows a breakpoint no debugger takes and frees its own stack -- the old ExKernel version ran DebugBreak in the target and killed a process no debugger watched), GetCPFileNameFromRegistry, GetSystemRegistryQuota, Get/SetFirmwareEnvironmentVariableW / A (over ntdll's new Nt*SystemEnvironmentValueEx, XP's x86 kernel's STATUS_NOT_IMPLEMENTED), the NUMA functions (XP's code over NtQuerySystemInformation classes 55 / 60, now answered by ExNtos.sys as XP's kernel does: `exntos_numa.c`, A18) and NumaVirtualQueryNode, GetGeoInfoW / A, GetUserGeoID, SetUserGeoID, EnumSystemGeoID (XP's code over Windows XP SP3's geo.nls table -- ExKernel's old table had the ISO codes shifted from GeoId 127 on), EncodeSystemPointer / DecodeSystemPointer / RestoreLastError (forwarded to ntdll as on XP; EncodePointer / DecodePointer now ntdll's too) and the fourteen LZ functions (forwarded to the machine's lz32.dll). XPK32T.EXE (`test/xpkernel32test.c`): 161 of 161 on Windows XP SP3 and on Windows 2000 after an upgrade through the installer, one and two processors; the routine's host contract 2,445 checks (its RtlUnwind now comes back as Windows 2000's does: EBX, ECX, EDX, ESI, EDI zero -- the first build kept its frame in EBX and faulted after a handed-back breakpoint on Windows 2000). Not yet: GEO_FRIENDLYNAME / GEO_OFFICIALNAME (XP's names are kernel32's own translated resources). DEFERRED_LOWLEVEL.md A2, A4, A18, E1. |
| **Round 2: advapi32, gdi32 and shell32 functions the modules implemented but their DLLs did not export** | **17 DONE (2026-12-21).** Each compared with Windows XP SP3's code (symbols from Microsoft's server) and ported where it differed: MD4Init/Update/Final, MD5Init/Update/Final, A_SHAInit/Update/Final (XP's context layouts -- MD4's state first, SHA-1's byte count --, its update loop with the aligned / misaligned block paths, MD5Final/MD4Final clearing the block, A_SHAFinal starting the context again; `test/host/exadvapi_hash_hosttest.py` 5,725 checks identical to XP's advapi32 in the CPU emulator), RegSaveKeyExW/A (`exadvapi_savekey.c`: XP's client and NtSaveKeyEx's checks in order -- file created, merged class key, SeBackupPrivilege, format, master hive / hive root from the kernel's hive list; formats 1 and 2 through Windows 2000's RegSaveKey, version 1.3), IsTokenUntrusted, CreateCodeAuthzLevel/CloseCodeAuthzLevel/GetInformationCodeAuthzLevelW (the Safer functions' second names), SHTestTokenMembership, GdiGetBitmapBitsSize (XP's signed arithmetic; `test/host/exgdi_bitssize_hosttest.py` 51,160 checks). XPEXP2T.EXE (`test/xpexports2test.c`): 60 of 60 on XP SP3 and on Windows 2000 (one and two processors), in the acceptance suite. OPEN: msvcrt's 14 (ExWrapper's own scan/print engines; _set_SSE2_enable needs XP's SSE2 math routines), BroadcastSystemMessageExA/W (BSMINFO is win32k's), Get/Set/ClearBitmap|BrushAttributes (stock objects are win32k's; the table is not XP's), LogonUserExW/A (XP's LogonUserCommonW to port). DEFERRED_LOWLEVEL.md E2. |
| **Round 3: msvcrt's scanf / console / __crt* functions and ntdll's SList and DbgPrintEx family** | **DONE (2026-12-21).** msvcrt (13): _snscanf / _snwscanf / _cwscanf are Windows XP SP3's own input engines (`_input`, `_winput`, the console's), ported whole (`modules/exmsvcrt/exmsvcrt_input.c`); _putwch, _cputws, _cwprintf, _getwch, _getwche, _ungetwch, _cgetws are XP's console code (`exmsvcrt_conio.c`, rewritten); __crtCompareStringW / __crtGetStringTypeW / __crtLCMapStringW are XP's NLS wrappers (`exmsvcrt_locale.c`) -- `test/host/exmsvcrt_xpcode_hosttest.py` 35,109 checks against XP's msvcrt in the CPU emulator, 0 differences. ntdll (16): Windows XP's lock-free SList (cmpxchg8b, XP's depth and sequence, the pop's fault resumed) under its seven ntdll names, kernel32's SList names on the same code; Windows XP's DbgPrintEx / vDbgPrintEx / vDbgPrintExWithPrefix and the debug-print filter (Dbg/Nt/ZwQuery/SetDebugFilterState), the filter kept by ExNtos.sys from `Session Manager\Debug Print Filter` as XP's kernel keeps it (`exntdll_dbgprint.c`, `exntos_debugfilter.c`). `test/xpmsvcrt3test.c` (XPMSV3T) and `test/xpntdll3test.c` (XPNTD3T): Windows XP SP3 57 / 57 and 26 / 26; upgrade acceptance run #81 XPNTD3 26 / 26, XPMSV3 56 / 57 -- the one failure the test's own (it read the screen back after its verdict line had scrolled a full console; fixed), every other test, all ten Office applications and OFFDOC 38 / 38 as before. _set_SSE2_enable stays OPEN (XP's eight SSE2 math routines). DEFERRED_LOWLEVEL.md E3. |
| **Start-up and logon time, with and without ExWrapper** | **MEASURED (2026-12-21, again with a sampling profile 2026-12-22); a starvation defect FIXED. 2026-12-22 (two processors, network, AnyDesk's service manual, 3 rounds): boot to the logon screen median 60.9 s with ExWrapper vs 81.5 s without; logon the same spread on both (slow runs = Explorer's own extra 3.5 s of processor time, with and without ExWrapper); the profile puts Explorer's logon time in Windows 2000's own kernel code on both machines, ExWrapper's modules in a handful of samples, and AnyDesk's own program (started by its Run key, running only thanks to ExWrapper) at 8-11% of the logon's samples.** `harness/measure-logon.sh` (boot = the disk still at the logon screen, logon = Enter to the first program of the Run key, `test/logontimeline.c` listing every process with its start and processor time) and `test/procstartbench.c` (the cost of starting a program). One processor: boot 31.9 s with ExWrapper against 44-46 s without (Windows XP's fast system calls), logon 4-5 s both. Two processors with a network card: logon the same (median 10.6 s both); boot about 8 s longer with ExWrapper -- the AnyDesk service, which starts only with ExWrapper, used 11.6 s of processor time and held the services after it back by 10.7 s (`sc.exe` is not part of Windows 2000: the first attempt to set it to manual start did nothing). Starting a program that loads user32 costs about 16 ms more in the emulator (ten more modules: the ExNls / ExVersion forwarders and ExCompat's activation-context support) -- OPEN, options in DEFERRED_LOWLEVEL.md. Found and fixed: test-and-set spin locks that never backed off (two of them for the same SLists) could starve a lower-priority holder on one processor until the balance-set manager's boost (~4 s); now XP's lock-free SList, and the other locks spin briefly, then SwitchToThread, then Sleep(1). DEFERRED_LOWLEVEL.md "Start-up and logon time". |
| **Windows XP's HTTP Server API (WCF's registration, every HTTP Server API program)** | **DONE (2026-12-22).** Windows XP SP3's own httpapi.dll and http.sys, taken by the installer from the user's XP media, with the demand-start service "HTTP" as XP has it. http.sys imports 25 kernel routines Windows 2000 lacks -- ExNtos.sys rebuilds the kernel's and the HAL's export directories in memory with Windows XP SP3's code for each (push locks, in-stack queued spin locks, the kernel-mode WMI consumer through ExSvcHost's WMI bridge, the IPv4/IPv6 text routines, ...; XPKTEST 72/72 on XP SP3 and on Windows 2000) -- and opens `\KernelObjects\LowMemoryCondition` at start, which ExNtos.sys now keeps as XP's memory manager does ("System error 3" before). HTTPAPIT (service start, URL reservation, a loopback request answered) 22/22 on XP SP3 and on Windows 2000 (upgrade acceptance #88, the first start after the installation). Found and fixed on the way: the service's configuration store -- Parameters\SslBindingInfo and Parameters\UrlAclInfo, which Windows XP's setup creates with the service -- was created only by httpapi.dll's HttpInitialize, after it had started the driver; at that first start http.sys logged event 15009 ("An error occured while initializing namespace reservations", 0xC0000034) and refused every reservation and URL registration with 87 until it was restarted (acceptance #86 / #87). The installer now creates both keys with the service. DEFERRED_LOWLEVEL.md A19, A20, B22. |
| **wintrust's catalog removal (Windows XP's package installer, the WIC of .NET 3.0 / 4.0)** | **DONE (2026-12-22).** ExTrust.dll (new module): CryptCATAdminRemoveCatalog and CryptCATAdminResolveCatalogPath as Windows XP's over Windows 2000's catalog store, CryptCATAdminEnumCatalogFromHash repointed to XP's rule (a catalog whose file is gone is passed by). CATRMT 25/25 on XP SP3 and on Windows 2000 (acceptance #86). DEFERRED_LOWLEVEL.md B23. |
| **rpcrt4's RpcServerUnregisterIfEx (WPF: milcore.dll 3.0, WPFFontCache 4.0)** | **DONE (2026-12-22).** Windows XP's code over Windows 2000 Update Rollup 1's runtime: the interface unregistered, its strict context handles destroyed on every OSF and LRPC association (run down when asked; a handle a call holds when the call lets it go). RPCUNRT 40/40 on XP SP3; on Windows 2000 every local check passes, the authenticated TCP half in the next run. DEFERRED_LOWLEVEL.md B24. |
| **advapi32's LogonUserExW / LogonUserExA** | **DONE (2026-12-22), Windows XP's code.** LogonUserCommonW / L32pLogonUser ported (profile buffer, logon SID, quota limits); Windows 2000's LSA serves the logon to TCB holders only, so LOGONEXT runs its checks as LocalSystem (16/16 on XP SP3). A logon broker for callers without the privilege (XP's answer for everyone) is OPEN. DEFERRED_LOWLEVEL.md B25. |
| **The kernel image's version for presented installers (ExCompat)** | **DONE (2026-12-22).** A process ExCompat or ExSpoof presents with a newer Windows (its PEB newer than KUSER_SHARED_DATA's version) reads the system directory's ntoskrnl.exe's version resource as the presented Windows' kernel image (Windows XP SP3: 5.1.2600.5512, in VS_FIXEDFILEINFO only): kernel32's LoadResource gives a presented copy when the resource is the kernel image's, read from a view of that very file (its mapped-file name), so update.exe's own reading of the mapped file and version.dll's GetFileVersionInfo both see it, and copies of the file do not. Microsoft's package installer (update.exe) chooses a Windows 2000 or Windows XP payload by that file. `modules/excompat/exc_kernelimage.c` (a verified-prologue redirect of kernel32's LoadResource in the presented process only; a first version on version.dll's GetFileVersionInfoW missed update.exe 6.2.29.0, which maps the file itself). KRNLVER (`test/kernelversiontest.c`): not presented, every read the file's own; given XP SP3 by ExCompatCfg and by ExSpoof, 5.1.2600.5512 by update.exe's way, as a data-file module and through version.dll by every name (12/12 each on Windows 2000; 12/12 on XP SP3, genuine). DEFERRED_LOWLEVEL.md ".NET Framework on Windows 2000". |
| **Windows Installer 4.5's own messages (installer)** | **DONE (2026-12-22).** msi.dll 4.5 loads its message strings with the downlevel MUI loader it carries for Windows XP and 2000, which looks for a language only at `system32\MUI\<language id>\msimsg.dll.mui` (traced live with gdb); the installer had put the resource beside msimsg.dll alone, so no message of Windows Installer's own had a text, and msi.dll then strips a question's buttons and its answer -- the restart question of the .NET Framework 4 setup (its own user interface, `/norestart`) went unanswered and Windows Installer restarted the machine in the middle of the setup (1641). The installer now puts the resource for the Windows language into MUI\<system UI language> (and the user's when it differs), recorded and removed at uninstall (Section 10b). MSIUI (`test/msiuitest.c` with two packages from `test/msiui/`): a record and a string handler get the service's messages with their texts, the restart question arrives with its Yes/No buttons and the answer No gives 3010 -- 12/12 on Windows XP SP3 and on Windows 2000 with ExWrapper (before: the machine restarted). DEFERRED_LOWLEVEL.md B26. |
| **AddPrinterDriverEx's APD_COPY_FROM_DIRECTORY, the x64 print environment (ExSpool, installer)** | **DONE (2026-12-22).** Windows XP SP2's flag, read from XP's localspl.dll with its symbols: the driver's files from the folders the DRIVER_INFO names (Windows 2000's spooler reads only the printer driver directory: ERROR_FILE_NOT_FOUND). ExSpool applies XP's checks (levels 2/3/4/6, local driver and configuration files), stages the files where Windows 2000's spooler reads them as the caller, calls Windows 2000's own function and leaves the directory as it was (`exspool_driver.c`; winspool.drv repoints AddPrinterDriverExW / A, originals at aliases 1100 / 1101). The installer lists Windows XP SP2's "Windows x64" print environment (Section 10k) -- the .NET 3.0 XPS pack's `printfilterpipelinesvc /RegServer` installs the XPS Document Writer with the flag and copies its x64 print processor there. PRNDRV (`test/printdrivertest.c`): 15/15 on Windows XP SP3 and 15/15 on Windows 2000, the same answers. DEFERRED_LOWLEVEL.md B27. |
| **msvcrt's _set_SSE2_enable and Windows XP's SSE2 math routines (ExMsvcrt)** | **DONE (2026-12-22).** The last of E2's msvcrt functions. Windows XP SP3's msvcrt runs ceil, floor, modf, atan, exp, log, log10 and pow (and the _CI forms) in SSE2 once a program calls _set_SSE2_enable(1) and MXCSR and the x87 control word mask every exception. The augmented msvcrt.dll repoints the thirteen exports and __setusermatherr at ExMsvcrt (originals at aliases 1100..1113) and exports _set_SSE2_enable: XP's dispatchers, Windows 2000's own x87 routine where XP runs its x87 one, Windows XP's SSE2 routines instruction for instruction (`exmsvcrt_sse2math.S`, the first module source in assembly; the build assembles *.S), XP's __libm_error_support (errno, the program's _matherr). ExMsvcrt is now loaded into most processes (__setusermatherr): its start is light and cannot fail, the TLS slot of _wcserror is taken on first use. Host test: 798,204 checks against XP's msvcrt in the CPU emulator, no difference; SSE2MATH (`test/sse2mathtest.c`) 185/185 on Windows XP SP3 (Core 2) and 185/185 on Windows 2000 with ExWrapper on a Core 2 (acceptance run #90). DEFERRED_LOWLEVEL.md E4. |
| **WPF (.NET Framework 3.0 and 4.0) on Windows 2000: the service accounts by name, Windows XP's per-user system parameters, Windows XP's Text Services Framework** | **DONE (2026-12-22).** NETWPF passes on the 3.0 and 4.0 runtimes (3 of 3 each), with NETHELLO / NETFORMS as before. (1) WPF 4's font cache client binds with mutual authentication naming "LocalService"; Windows 2000's RPC runtime resolves it with LookupAccountNameW as XP's does, and W2K's LSA knew no such name (0x80070534): the augmented advapi32 now repoints LookupAccountNameW/A, LookupAccountSidW/A and LsaLookupSids at ExAdvapi (aliases 1170..1174) with Windows XP's short names, buffer sizes and mixed-batch answers -- ACCTNAME (`test/acctnametest.c`) 56 / 56 on XP SP3 and Windows 2000. (2) WPF 4's DirectWrite reads SPI_GETFONTSMOOTHINGCONTRAST; Windows 2000 refused the six per-user DWORD parameters XP added (0x2008..0x2013): SystemParametersInfoW / A repointed at ExUser (aliases 1123 / 1124) with XP's rules measured on XP, values under Control Panel\\Desktop, session-only changes in a volatile key -- SYSPARAM (`test/sysparamtest.c`) 63 / 63 on both. (3) WPF loads msctf.dll once a text service is registered (Office 2010's): Windows XP's msctf.dll from the user's XP media (xpsys, registered by its own DllRegisterServer), with ntdll's RtlUnhandledExceptionFilter (ExNtdll) and user32's IsWindowInDestroy (ExUser) -- TSFTEST (`test/tsftest.c`) 9 / 9 on XP SP3, 13 / 13 on Windows 2000 with Office. DEFERRED_LOWLEVEL.md E5. |
| **.NET Framework 2.0 / 3.0 / 3.5 / 4.0 through their own installers** | **IN PROGRESS (2026-12-22).** The user's installers run silently on a copy of an acceptance machine, 3.0 and 4.0 through the XP SP3 presentation (ExCompatCfg / ExSpoof); `test/dotnet/NetHello.cs`, `NetForms.cs`, `NetWpf.cs` compiled in the guest by each Framework's csc.exe. **2.0 SP1 installs and runs** (NETHELLO 7/7, NETFORMS 6/6). **4.0 installs and runs** (setup exit 0; with its own csc.exe NETHELLO 7/7 and NETFORMS 6/6 on the 4.0 runtime; the WPF 4 check next) -- after EnumerateTraceGuids (TRACEGT), setupapi's Windows XP names (XPSETUP 94/94), wintrust's catalog removal (CATRMT) and the WIC package that .NET 3.0's setup installs. **3.0 installs** (setup exit 0: WIC, the XPS pack's Windows XP payload, WCF, WPF, WF and the Framework's MSI) -- after its XML Paper Specification pack had chosen its Windows 2000 payload by the kernel image's file version (update.inf's W2K.Condition: ntoskrnl.exe >= 5.1), leaving out prntvpt.dll, which the 3.0 setup detects the pack by (DepCheck_Result 1, 1603): now ExCompat's kernel image version presentation (row above). **The XPS Document Writer prints** (row below). **WCF and WF run:** NETWCF 5/5 on 3.0 and 4.0 (BasicHttpBinding through the HTTP Server API, NetTcpBinding with transport security, NetNamedPipeBinding), NETWF 3/3 on 4.0 and on 3.0 (its performance counters' EXE custom action now runs, row below). OPEN: WCF's WMI provider (a decoupled provider: Windows XP's WMI hosting, not in Windows 2000's). The HTTP Server API (WCF's registration) and RpcServerUnregisterIfEx (WPF's milcore) are DONE (rows above). 3.5 needs the real 3.0 SP1 package (the archive's NetFx3SP1.reg fakes it and is not used; its netfx35_x86.exe is the 3.5 layer alone). DEFERRED_LOWLEVEL.md ".NET Framework on Windows 2000". |
| **The XPS Document Writer (.NET Framework 3.0's XPS pack) on Windows 2000** | **DONE (2026-12-22).** Every CreateDC of the printer failed with ERROR_BAD_DRIVER_LEVEL (119): the pack's driver mxdwdrv.dll refuses in its DllMain to load below Windows XP SP2 (VerifyVersionInfoW 5.1 SP2), so Windows 2000's spooler -- like XP's, IsKMPD: a driver that does not load is kernel-mode -- reported it as a kernel-mode driver and win32k tried to load it as one (watched live with hardware breakpoints). The module policy (ExVersion, AppCompat `*`) now names a product by the leading numbers of its product version, and the installer's `ExCompatCfg /preset xpsep` adds 6.0.5824 -- the build of every module of the pack -- so they see Windows XP SP3 in the spooler and in every printing program, while Internet Explorer 6 (6.0.2800) keeps Windows 2000's version. XPSPRINT 8/8 (a page printed from a GDI program becomes a valid XPS document), NETXPS 5/5 on .NET 3.0 and 4.0 (WPF reads and writes XPS, System.Printing, the PrintTicket provider prntvpt.dll: 92 page sizes, Letter default), VERSIONT with the pack's VerifyVersionInfoW gate and an IE 6 probe (43/43 on Windows XP SP3). DEFERRED_LOWLEVEL.md B28. |
| **Windows Installer 4.5's EXE custom actions: Windows XP's SaferComputeTokenFromLevel and NtCompareTokens (ExAdvapi, ExNtdll)** | **DONE (2026-12-22).** msi.dll 4.5 starts every EXE custom action with a token from SaferComputeTokenFromLevel(FULLYTRUSTED, SAFER_TOKEN_MAKE_INERT); Windows 2000's advapi32 has none, so every EXE custom action failed with 1721 -- WF 3.0's PerformanceCounterInstaller.exe among them, and with it WF 3.0's runtime. Now Windows XP's code (`exadvapi_safertoken.c`, read from XP's advapi32 with its symbols): the five levels' token definitions XP's engine enforces, deny-only groups, DISABLE_MAX_PRIVILEGE, restricting SIDs, owner, the default DACL's ACEs, Safer flags, NULL_IF_EQUAL, MAKE_INERT, COMPARE_ONLY, Safe Mode; and Windows XP's NtCompareTokens (`exntdll_comparetokens.c`). SAFERTOK (`test/safertokentest.c`) 74/74 on Windows XP SP3 and on Windows 2000 (acceptance #92 too, uninstall clean); MSIUI's MSIUI3.MSI runs an immediate, a deferred and a LocalSystem EXE custom action on both (19/19); on the .NET machine WF 3.0 reconfigured, InstallPerfCounters ran and NETWF 3.0 passes 3/3. DEFERRED_LOWLEVEL.md B29. |
| **Windows XP's fast system calls (SYSENTER, KiFastSystemCall, SharedUserData->SystemCall)** | **DONE (2026-12-17), as on XP from the kernel up.** ExNtos.sys (`modules/exntos/exntos_fastcall.c`) loads every processor's SYSENTER registers with Windows XP's KiFastCallEntry built on Windows 2000's own KiSystemService (the frame an int 2Eh leaves; the exit Windows 2000's iretd), with XP's single-step case (a debug-trap filter, KiFastCallEntry2's frame), its virtual-8086 case and the registers reloaded after a sleep state (a #GP filter and the PowerState callback); at boot the setup runs when smss is created, the moment XP's kernel looks the entries up. SharedUserData->SystemCall / SystemCallReturn point at the augmented ntdll's KiFastSystemCall / KiFastSystemCallRet / KiIntSystemCall -- Windows XP's 24-byte block byte for byte, a header-less routine with entries at +4 and +10h. Once in service the driver stays until the restart (as XP's kernel keeps the path); upgrades replace it at the restart, the uninstall disables and deletes it. Windows 2000's own ntdll stubs keep int 2Eh (the lmhsvc stack lesson, A11). FASTCALL 18 of 18 on XP SP3 and on Windows 2000 (services through each entry, 4 threads, a debugger stepping through SYSENTER), also after an upgrade over the running driver and after the machine resumed from hibernation (SYSENTER registers reloaded); host tests 71 + 1628 + 2222 checks. Upgrade acceptance run #75: FASTCALL 18 of 18 and every other test, all 10 Office applications, OFFDOC 38 of 38; the uninstall check after it clean (the driver disabled and deleted, 26 originals back). **Several processors (2026-12-17):** the lab machine switched to "ACPI Multiprocessor PC" in Device Manager and ExWrapper's setup run again: FASTCALL 22 of 22 on two processors (the test now also goes through every processor in turn and steps the debugged child on each), three instances at once, after hibernation; upgrade acceptance run #76 on the Office master switched the same way, with two processors: every test passed. The uninstaller keeps a file Windows put in system32 since the install whatever its version (the multiprocessor builds have the backups' versions: putting the uniprocessor ones back stopped Windows with c0000249). DEFERRED_LOWLEVEL.md A10. |
| **Error 1920** — osppsvc (SPP service) won't start | **SOLVED + validated end-to-end.** |
| **Error 25004** — product-key validation fails | **FIXED + CONFIRMED on W2K (2026-12-07).** Root cause: osppsvc's XML license engine needs CryptoAPI **PROV_RSA_AES (type 24)**, which W2K lacks (`NTE_PROV_TYPE_NOT_DEF`, captured live). Fix: a PROV_RSA_AES provider in ExAdvapi (`exadvapi_aesprov.c` on `core/crypto`), handed to osppsvc in memory. Installer-based run #3: `Installing PIDKEY` → `Starting ConsumeRight` → `InstallExecute. Return value 1`. |
| **InstallOSppMof** — Windows Installer 1603 in `InstallFinalize` | **FIXED + VALIDATED on W2K (2026-12-07, run #4).** W2K's mofcomp cannot store `OSPPWMI.MOF`'s `__Win32Provider.HostingModel` (XP-only). ExCompat now renders the W2K form on the fly inside mofcomp (`exc_mofrender.c`; 2469 host checks). Run #4: "MOF file has been successfully parsed … Done!", `InstallFinalize` = 1. |
| **Office 2010 ProPlus install** | **COMPLETES on W2K SP4 + Rollup 1 (2026-12-07, run #4): setup exit code 0.** "Successfully installed package: ProPlusWW"; SPP events 1016 "Proof of Purchase installed successfully" + 1003 licensing check. Acceptance run (pure installer build + `OSPP.VBS /dstatus`) = run #5. |
| **Office 2010 applications start** | **10 of 10 START on W2K (2026-12-14, upgrade acceptance runs #44 to #47; 9 of 10 from runs #13 and #14 on, 8 of 10 since run #6):** Word, Excel, PowerPoint, Outlook (startup wizard), Access, Publisher, OneNote, InfoPath, SharePoint Workspace and Picture Manager reach their main window. Fixed on the way (all from XP SP3 RE, see DEFERRED_LOWLEVEL.md "Office 2010 applications"): MSO.DLL's DllMain version gate (ExCompat product-qualified XP entries + installer `/preset office2010`), Side-by-Side loader with XP's system default context (GDI+), SetThreadUILanguage (InfoPath), memory resource notifications (ExSvcHost events), XP Shell Item + SHCreateFileExtractIconW, the kernel32/ole32/shlwapi/ws2_32/rpcrt4/advapi32/shell32 forwarders of `tools/augment_sysrepl_office.py`; SharePoint Workspace: Windows XP's CopyFileEx flags (ExKernel) and 64-bit integer OLE Automation (ExOleaut); **PowerPoint: Windows XP's Direct3D 9 on Windows 2000's own kernel** (the "Direct3D 9" row below). |
| **Steam (the last Windows XP client) on Windows 2000** | **IN PROGRESS (2026-12-14).** Steam.exe ended at start (exit 1: "PlatformSocketsInit failed ... (10022)" -- Windows 2000's msafd.dll has no ConnectEx / DisconnectEx). Step 1, done and verified: ConnectEx / DisconnectEx / SO_UPDATE_CONNECT_CONTEXT in the TCP/IP provider (the augmented msafd.dll forwards WSPStartup to ExWsock; `test/connectextest.c` 33 of 33 on XP SP3 and on Windows 2000, acceptance runs #49 and #50); iphlpapi's TCP/UDP owner tables for steamclient.dll (`test/tcptabletest.c` 34 of 34 on both: the owning process of each endpoint from Windows 2000's handle tables); GetGeoInfoA for ICU; StopTraceA for steamservice.dll. Step 2, done and verified: Windows XP's raw input for SDL2.dll (statically imported by SteamUI.dll and Steam's other UI modules) -- ExUser, `modules/exuser/exuser_raw*.c`, `test/rawinputtest.c` 23 of 23 with the same values on XP SP3 and on Windows 2000 (device list and names, registrations, keyboard and mouse records also with the cursor clipped to 2x2, GetRawInputBuffer with XP's one-record refusal, RIDEV_NOLEGACY) -- and GetLayeredWindowAttributes for Chromium Embedded. Step 3, done and verified: Steam's start under LTRACE (`test/launchtrace.c`, which now loads user32 first -- the launch gate -- and reports every thread's stack at its time limit) loaded steamclient.dll and stopped after "CalcUnIPThisBox - GetAdaptersAddresses returned 232": ExWsock's GetAdaptersAddresses is now Windows XP SP3's own algorithm (the loopback interface always listed, Windows XP's packing, friendly names, DNS data, multicast groups, prefixes; NhGetInterfaceNameFromDeviceGuid added) -- `test/adaptersaddrtest.c` 19 of 19 without and 24 of 24 with a network card, on XP SP3 and on Windows 2000; acceptance run #52 passed. With it Steam goes on as on Windows XP and opens its window ("CREATE NEW ACCOUNT / LOGIN TO AN EXISTING ACCOUNT", the same as XP's): no assertion, no unhandled exception, the start-up threads finish, the main thread waits in its message loop. Step 4, done and verified: the name functions Steam's client finds its servers with -- getaddrinfo / GetAddrInfoW / freeaddrinfo / getnameinfo / GetNameInfoW are now Windows XP SP3's ws2_32 algorithm (`exwsock_addrinfo.c`; `test/addrinfotest.c` 22 of 22 on XP SP3 and on Windows 2000, the resolver before 4 of 22), and ntdll's sixteen IPv4 / IPv6 text routines Windows XP's code (`exntdll_iptext.c`; `test/host/exntdll_iptext_hosttest.py` 123,086 checks against XP's ntdll, 0 failures); acceptance run #53 passed (ADDRINFO 22 of 22, all 10 Office applications, OFFDOC 38 of 38) and the uninstall check after it: the machine is as Windows had it. Step 5, done and verified: the Windows XP functions Steam looks up at run time by name (`tools/xp_program_import_audit.py --xp-system32` lists the Windows XP function names the images hold as text): hid.dll's HidD_GetInputReport / HidD_SetOutputReport / HidD_GetMsGenreDescriptor (ExHid, `modules/exhid/`; the augmented hid.dll forwards them -- SDL's HID support gave HID up without them and loaded and unloaded hid.dll every few seconds; now hid.dll stays loaded), ntdll's NtOpenProcessTokenEx / NtOpenThreadTokenEx and Zw names (Windows XP's kernel rules: OBJ_KERNEL_HANDLE alone accepted) and the sixteen IP text routines forwarded, kernel32's GetSystemDEPPolicy / GetProcessDEPPolicy / SetProcessDEPPolicy (Windows XP SP3's code, Windows 2000 answering as XP's AlwaysOff policy), psapi's GetPerformanceInfo, iphlpapi's CancelIPChangeNotify -- `test/xplookupstest.c` 13 of 13 on XP SP3 and 14 of 14 on Windows 2000 (runs #54 and #55), every answer the system's own; the uninstall checks after runs #54 and #55 clean (25 originals, hid.dll among them); Steam's window as on XP. Run #55 also took the raw input test's RIDEV_NOLEGACY sample again when another program's window disturbs it: runs #51, #53 and #54 had failed that check because Windows 2000's "Getting Started" screen came up over the test window (RAWINPUT 25 of 25 in run #55 and on XP SP3). Step 6, done and verified: Steam's run on Windows 2000 compared with XP's DLL by DLL showed WMI's client side stopping after wbemprox.dll -- steamclient.dll connects to ROOT\CIMV2 with WBEM_FLAG_CONNECT_USE_MAX_WAIT to read the BIOS, and Windows 2000's locator refuses every connection flag (0x80041008). ExWbem (`modules/exwbem/`, a COM server in system32\wbem, registered by the installer as CLSID_WbemLocator's server, the server before kept and put back at uninstall) is Windows XP SP3's CLocator::ConnectServer around Windows 2000's own locator: the 60-second cancellation window (CoEnableCallCancellation, CoGetCancelObject), the retry after RPC_S_CALL_FAILED, the flag not passed on -- `test/wmiflagstest.c` 8 of 8 on XP SP3 and in acceptance run #56 (everything else as before), the bounded wait with the WMI service's process suspended RPC_E_CALL_CANCELED after 60 s on both systems, the uninstall check clean (the class's registration Windows' own again), Steam loading wbemsvc.dll and fastprox.dll as on XP. Step 7, done and verified: Steam's web browser -- it is enabled only on a CPU with SSE2 (bin\chromehtml.dll; the lab VMs' Pentium III has none, so it was off on XP and Windows 2000 alike); with SSE2 Windows 2000 could start no page renderer: Chromium's sandbox puts each in a job with JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE, which Windows 2000's kernel refuses. Windows XP's flag (ExKernel's SetInformationJobObject / QueryInformationJobObject, the ExSvcHost service ending a guarded job's processes with exit code 0 when its last handle is closed -- at once when the owning process ends, within 200 ms after an explicit close): `test/jobclosetest.c` 16 of 16 on XP SP3 and in acceptance run #57 (all else as before), the uninstall check clean; Steam on the #57 machine: the renderer starts sandboxed and the page is drawn ("Error Code: -105" offline, XP's -106: Windows 2000 has no NLA namespace). Found for the next steps: XP's network location awareness, and SHA-2 certificate signatures in crypt32 (HTTPS). Step 8, done and verified: Steam's secure pages -- Chromium has crypt32 judge every server certificate (CertGetCertificateChain, CertVerifyCertificateChainPolicy with the SSL policy), every web certificate is signed with SHA-256 today, and Windows 2000's crypt32 knew no SHA-2 signature: every such chain had CERT_TRUST_IS_NOT_SIGNATURE_VALID, the SSL policy answered TRUST_E_CERT_SIGNATURE. The two crypt32s reverse-engineered: the signature code is the same (the provider type comes from the signature algorithm's table entry); XP SP3's table has exactly ten entries more (sha256 / sha384 / sha512, their NoSign entries, sha256RSA / sha384RSA / sha512RSA with PROV_RSA_AES, the SERIALNUMBER attribute). The installer registers those ten through crypt32's own CryptRegisterOIDInfo (`modules/exsetupgui/exoidinfo.c`; hashes and NoSign before the built-in table, the rest after it, so lookups sharing a key find what XP finds), and crypt32 verifies through ExAdvapi's PROV_RSA_AES; another program's registration is kept, the uninstall removes ExWrapper's. `test/certsha2test.c` (CERTSHA2.EXE, test certificates from `test/host/make_sha2_test_certs.py`): 103 of 103 on XP SP3 and in acceptance run #58 (Windows 2000 before: every SHA-2 check failed), everything else as before, the uninstall check clean. Root certificates need nothing: Windows 2000 SP4's crypt32 already has XP's automatic root update. Steam's browser on the run #58 machine opens https://store.steampowered.com/join/ (the lab's HTTPS server, a SHA-256 / SHA-384 chain) with its padlock. Step 9, done and verified: Windows XP's Network Location Awareness -- Chromium asks the NS_NLA name space whether any network is connected (WSALookupServiceBegin with NS_NLA) and keeps a lookup open for change notifications (WSANSPIoctl SIO_NSP_NOTIFY_CHANGE); Windows 2000 had no NS_NLA provider (10108), so Steam's browser took every machine as online ("Error Code: -105" offline, XP's -106). Windows XP's NLA, reverse-engineered from mswsock.dll 5.1.2600.5512 with its symbols, rebuilt: the provider in ExWsock (`modules/exwsock/exwsock_nla.c`, NSPStartup; registered in Winsock's catalog by the installer as XP has it, removed at uninstall: `modules/exsetupgui/exnlareg.c`), XP's WSANSPIoctl over Windows 2000's own name space queries and XP's return to the provider after a notification (`exwsock_nsquery.c` -- ws2_32's own exports are never repointed: WSAStartup checks 106 of them, acceptance run #59), the service in ExSvcHost (`modules/exsvchost/exsvchost_nla.c`: XP's LPC ports, messages, sections, LUP_DEEP's connectivity, notifications by event, APC, completion port and window message; replies through each connection's port, as Windows 2000's NtReplyPort refuses a waitable port: run #60), `include/exnla.h`. `test/nlatest.c` 102 of 102 and 138 of 138 (without and with a network card) on XP SP3 and on Windows 2000. Run #61 found the job guardian's OVERLAPPED offset left as the stack had it (step 7's code): a negative one made every ReadFile on the pipe fail, so every request got ERROR_PIPE_NOT_CONNECTED in one boot of seven; proven by writing a negative offset into the running service (`test/pipeoffsetprobe.c` shows the system's refusal on XP and Windows 2000 alike), fixed, with an orderly ExSvcHost stop and ExKernel sending again a request the service dropped. Acceptance run #62: every test (NLATEST 102, JOBCLOSE 16, CERTSHA2 103, ...), all 10 Office applications, OFFDOC 38 of 38; the uninstall check clean (Winsock's name space catalog as Windows had it); Steam on the run #62 machine offline: "Error Code: -106", as on XP. Details: DEFERRED_LOWLEVEL.md "Steam on Windows 2000". |
| **AnyDesk 9.8.5 on Windows 2000** | **RUNS AND INSTALLS AS ON XP (2026-12-16).** Four gaps, each closed from Windows XP's own behaviour: its packer stub imports nothing and Windows 2000's loader loaded no kernel32 for it (the augmented ntdll's LdrInitializeThunk routine loads it as XP's LdrpInitializeProcess does; NOIMPORT 6 of 6 on both); ConvertFiberToThread (XP's code over the TEB byte HasFiberData, which ExKernel's ConvertThreadToFiber and DeleteFiber keep as XP does; FIBERS 11 of 11 on both) and IsGUIThread (XP's answer); its service accepts SERVICE_ACCEPT_SESSIONCHANGE, which Windows 2000's service controller refused, so it never left START_PENDING (ExAdvapi passes the status on without the bit and delivers SERVICE_CONTROL_SESSIONCHANGE from the events ExWinlogon records; SVCSESS 12 of 12 on both). The main window, settings and the installed service now behave as on XP; "Disconnected from the AnyDesk network" on both only because the lab is offline. Sessions over a LAN (direct IP, port 7070) work both ways: XP -> Windows 2000 (Accept dialog, the remote screen, keyboard and mouse) and Windows 2000 -> XP (2026-12-16). DemoForge Mirage (DFMirage 2.0.301, the mirror driver AnyDesk uses when it is installed): installs on Windows 2000 as on XP, silently and without a restart (its root-enumerated device ROOT\DISPLAY\0000 started, \Device\Video2 in the video map); AnyDesk then captures through it ("Selecting mirror driver ... desk_rt.mirr_driver - Attaching") instead of the DirectDraw/GDI fallback it used before ("Mirror driver not found"). The machine's sessions through wtsapi32 as on XP (2026-12-17): Windows 2000 Professional has no terminal server and its winsta.dll refused every WinStation call (ERROR_APP_WRONG_OS, 1151 -- AnyDesk logged "Could not enumerate sessions (1151)"); ExAdvapi now answers WTSEnumerateSessions / WTSQuerySessionInformation for the console session with XP's answers, its user from ExWinlogon's record of winlogon's logons and logoffs (WTSSESS 27 of 27 on both, 3 of 16 before; DEFERRED_LOWLEVEL.md B17), and AnyDesk's service no longer logs the error. AnyDesk's remaining log lines on Windows 2000 are XP's own (shcore.dll, integrity level, Core Audio, the taskbar message filter) or features Windows 2000 does not have (no Windows Firewall, no UPnP NAT traversal, no taskbar-animation setting). Its session actions as on XP (2026-12-17, the kernel debugger on both systems): Lock device (LockWorkStation) and Sign out user (ExitWindowsEx in the user's session; AnyDesk restores the session at the logon prompt and keeps it after the next logon); Switch user needs XP's Fast User Switching and Welcome screen, which Windows 2000 does not have, so AnyDesk lists it as not supported there; Restart remote device and TCP tunnels were not supported with XP as the remote either. AnyDesk 9.8.5 also showed its own crash report once on XP SP3 in the lab (after the other machine went away), so such a report alone does not point at Windows 2000. |
| **Windows 2000 restarting itself every few minutes on a network ("services.exe terminated unexpectedly with status code 128")** | **FIXED (2026-12-16), found with the kernel debugger.** With a second machine on the LAN, Windows 2000 + ExWrapper restarted every 3-4 minutes: csrss ended services.exe with STATUS_ABANDONED (0x80, csrsrv's LPC_EXCEPTION branch -- an exception no frame handled) after lmhsvc.dll's NetBT thread (the TCP/IP NetBIOS Helper, inside services.exe) returned to address 0. lmhsvc sends NetBT an asynchronous IOCTL whose I/O status block lies in a frame that has returned when the request completes; the I/O manager then writes it 0x18..0x1C bytes below the waiter's return address -- dead stack under ntdll's own NtWaitForMultipleObjects stub, but where the augmented ntdll's wait routine (XP's answer to a satisfied WaitAll wait, A11) kept its return address. The routine now enters the kernel itself as the stub does (the service number read from the machine's own stub: `service@` in the recipe), so the stack during the wait is the stub's on every machine (DEFERRED_LOWLEVEL.md A11). Host tests: the routine against an emulated kernel that overwrites the dead stack during every wait, with a control showing the earlier shape fails it; the installer's augmenter refuses a service export that is not exactly a Windows 2000 stub. Lab: after upgrading through the installer, the first NetBT completion after boot wrote {0, 0} exactly where the old routine's return address was, and services.exe ran on; 30 completions in a row on name lookups, no restart. Upgrade acceptance run #74 (every test, all 10 Office applications, OFFDOC 38 of 38) and the uninstall check after it clean (2026-12-17). |
| **Power button** | **ASKS THE PROGRAMS AS ON XP (2026-12-16).** Windows 2000's winlogon powered off at once (NtSetSystemPowerState for the power policy's request, seen with gdb; unsaved work lost); ExWinlogon turns the request into the one Start > Shut Down makes (LOGON_LOGOFF, EWX_SHUTDOWN \| EWX_POWEROFF, taken live), so programs get WM_QUERYENDSESSION and can refuse (PWRBTN 2 of 2 on both; Notepad's "Save changes?" on both). DEFERRED_LOWLEVEL.md A15. |
| **AttachConsole (Windows XP's) on Windows 2000** | **DONE (2026-12-16), W2K == XP.** Windows 2000's console server could not attach a running process to a console. ExConsrv.dll (new module, inside csrss) adds XP's request 0x252 to name the target and attaches a thread's next AllocConsole request to that console exactly as XP's SrvAttachConsole does, out of the console server's own AddProcessRoutine and ConnectRoutine; ExKernel's AttachConsole names the target and lets Windows 2000's AllocConsole set the process up. Loaded through the augmented winsrv -> augmented ntdll routine (falls back to winsrv's own initialisation if ExConsrv.dll is ever missing). ATTACHC 16 of 16 with identical values on XP SP3 and Windows 2000. Chromium's --enable-logging now writes into the command prompt instead of a console of its own. |
| **Supermium 150 without flags** | **SAME AS XP (2026-12-16).** Supermium adds --no-sandbox itself on Windows XP-class systems (chrome.dll: GetVersion() <= XP -> AppendSwitch("no-sandbox"); Vista..8.1 -> "legacy-sandbox"); chrome://version and chrome://sandbox are identical on XP SP3 and Windows 2000. The desktop shortcut carries no flags. |
| **Google Chrome 49 and Mypal 78 (SSE2 and SSE builds) on Windows 2000** | **WORK AS ON XP (2026-12-15), Chrome with its sandbox on and no flags.** Fixed from Windows XP's own code: Chrome's menus (class style CS_DROPSHADOW and win32k's drop shadow, ExUser), its bubbles and pop-ups (WS_EX_COMPOSITED, ExUser), its crash handler (NtSuspendProcess / NtResumeProcess, ExNtdll) and its crash dumps (NtQuerySystemInformation's class 5 size report, class 57 and class 64 from ExNtos.sys, A8 / A12: the dump has XP's nine streams), every process list naming processes by their whole file names in any script as XP does (A13), a process's image file name in XP's kernel form for psapi's GetProcessImageFileNameW / A, which Mypal imports (A14, NtQueryInformationProcess class 27 from ExNtos.sys), the module version policy (ExCompatCfg /preset chrome49); Mypal's media play and loop with sound as on XP (no deadlock: LTRACE /locks); Windows XP's processor feature SSE2 for programs that ask IsProcessorFeaturePresent (A9, the ExNtos.sys kernel driver); a satisfied wait for all objects answered as XP does (A11, ntdll's NtWaitForMultipleObjects routine). Compared on 2026-12-16: chrome://gpu and Mypal's about:support match XP's but for each system's own display driver; Chrome ends its session as on XP when Windows is shut down from the Start menu. Windows XP's fast system calls are there too since 2026-12-17 (A10: SYSENTER from ExNtos.sys, ntdll's KiFastSystemCall block); ~~the power button shuts Windows 2000 down without telling programs~~ -- fixed since (A15, ExWinlogon): the power button now ends the session as the Start menu does, so Chrome closes as on XP. See DEFERRED_LOWLEVEL.md, "Google Chrome 49 ... on Windows 2000" and "Mypal 78 media". |
| **Licensing status (`OSPP.VBS /dstatus`)** | **WORKS on W2K (2026-12-08, upgrade acceptance runs #7 and #8 -- #8 with the final wmiutils.dll).** `OSPP.VBS /dstatus` returns, as on XP: "LICENSE NAME: Office 14, OfficeProPlus-KMS_Client edition", "LICENSE STATUS: ---OOB_GRACE---", "ERROR CODE: 0x4004F00C" (valid grace period), "REMAINING GRACE: 30 days" -- the expected state of a KMS client with no KMS host in reach. Root cause was WMI 0x80041013: wbemcore.log "Provider OSppProvider returned failure from call to initialize, error code 0x80040154"; OSPPWMI.DLL's `Initialize` caches the class factory of XP's WMI path parser (CLSID_WbemDefPath {cf4cc405-e2c5-4ddd-b3ce-5e7582d8c9fa}) and its ExecQueryAsync parses every query with XP's WQL parser (CLSID_WbemQuery {eac8a024-21e2-4523-ad73-a71a0aa2f56a}); both live in XP's wbem\wmiutils.dll, which Windows 2000 does not have. **New module `modules/exwmiutils` = wmiutils.dll for W2K**, both classes reimplemented from XP SP3; its report for the 12-section comparative test is byte-identical to XP's DLL's on the W2K VM (8 684 lines, `test/wmiutils_xp_reference.txt`; host suite `test/host/wmiutils_hosttest.py`, 53 checks under ASan/UBSan/LSan); the installer copies it to `system32\wbem` and registers it (run #7 transcript: `wbem\wmiutils.dll ... Done`; phase B verified it byte-for-byte; no OSppProvider error in wbemcore.log). Still open: Word draws "non-commercial use (Product Activation Failed)" in its title although the license is in its valid grace period -- the applications' own licensing check (MSO.DLL through osppc.dll), not WMI. |
| **Applications' license check ("cannot verify the license")** | **FIXED + VALIDATED on W2K (2026-12-08, upgrade acceptance run #10).** Every application painted "non-commercial use (Product Activation Failed)", reported "Microsoft Office Professional Plus 2010 cannot verify the license for this product" and closed. Root cause (gdb trace + Ghidra on MSO.DLL 14.0.4760): MSO's licensing client authenticates the service's answers -- PROV_RSA_AES verification context, AES-256 session key wrapped with the service's RSA key (`SLSetAuthenticationData`), HMAC-SHA1 over each answer vs `SLGetAuthenticationResult`. The provider reached osppsvc only and had no HMAC. Fix: the PROV_RSA_AES provider is system-wide (advapi32's 29 handle-taking CryptoAPI exports forwarded to ExAdvapi, originals at ordinal-only aliases 1100..1128) and gained `CALG_HMAC` / `CryptDeriveKey` / `CryptHashSessionKey`. Run #10: no license alert in any application; Word's caption "Document1 - Microsoft Word"; `aesprovtest.exe` 20/20. File > Help's empty product ID: next row. |
| **File > Help: no product ID, no activation status** | **FIXED + VALIDATED on W2K (2026-12-09, upgrade acceptance run #24): Word's File > Help shows "Product Activation Required", the product and its applications, "Change Product Key" and "Product ID: 02260-018-0000106-48511".** Root cause (gdb dump of Word's licence objects + Ghidra on MSO.DLL): the licence client turns the `office-LicenseType` policy ("KMS") into a number by comparing it with ten names through `CompareStringW(LOCALE_INVARIANT, NORM_IGNORECASE, ...)`; Windows 2000 has no invariant locale (LCID 0x007F arrived with XP) and refuses it with error 87, so the type fell back to 2 = Trial, the trial policy it then requires was missing, and the refresh stopped before the product ID and the activation state. New module **ExNls** = Windows XP's invariant locale for kernel32's 30 locale functions (originals at ordinal-only aliases 1102..1131), held to 2007 answers recorded on XP SP3 (`test/nlsinvariant_xp.h`) on the host (1930 checks, 33 mutants killed) and on the target (`nlsinvarianttest.exe`). Imports kernel32 only: csrss.exe loads it (user32/gdi32 import these functions). Details: DEFERRED_LOWLEVEL.md "File > Help shows no product ID". |
| **Outlook / SharePoint Workspace password prompt -- credui.dll** | **FIXED + VALIDATED on W2K (2026-12-09, upgrade acceptance run #27).** An import audit of every Office 2010 binary found Outlook's MAPI layer (OLMAPI32.DLL) and SharePoint Workspace (GROOVE.EXE) delay-loading `credui.dll!CredUIPromptForCredentialsW` -- a DLL Windows 2000 does not have, so the first server password prompt ended the program -- and OLMAPI32.DLL delay-loading `iphlpapi!GetBestInterfaceEx`. credui.dll is a whole Windows component, so XP SP3's comes from the user's media (`tools/xp_system_payload.py` -> `xpsys\` -> system32 as a shared file); the three advapi32 functions it imports and Windows 2000 lacks (`CredpConvertCredential`, `CredpConvertTargetInfo`, `CredpDecodeCredential`) are ExAdvapi's, reverse engineered from XP SP3's advapi32 (one-block copies with ntdll's code-page conversions, the secret encrypted with RtlEncryptMemory's cross-process option, XP's answers for unreadable caller memory), forwarded by the augmented advapi32.dll. `GetBestInterfaceEx` is ExWsock's (XP SP3's iphlpapi: IPv4 and IPv4-mapped destinations through Windows 2000's GetBestInterface, other IPv6 ERROR_NOT_SUPPORTED). `test/creduitest.c` gives the same 21 verdicts on Windows XP SP3 and on Windows 2000 + ExWrapper (block layouts, encryption round trips, user-name parsing, and the "Connect to" dialog opened as Outlook opens it, filled in by a helper thread, returning what was typed); IPHLP 8/8. Host tests: Credp 404 checks (55 of 55 mutants caught), GetBestInterfaceEx 27 checks (6 of 6). Still open (deferred, documented): credui's own saving of credentials needs CredGetSessionTypes / CredGetTargetInfoW / Cred*DomainCredentialsW (Outlook does not ask for it); InfoPath's activeds ordinal 30 (fixed since: ExAds, below). Details: DEFERRED_LOWLEVEL.md "Outlook's and SharePoint Workspace's password prompt". |
| **Publisher: no publication; its automation server closes at once** | **FIXED + VALIDATED on W2K (2026-12-09, upgrade acceptance run #29).** `CreateObject("Publisher.Application")` failed with RPC_E_DISCONNECTED: MSPUB.EXE posted WM_CLOSE to its own main window when its first blank publication could not be made (gdb: return values of every call of the start-up step, MSO's failure tags). Root cause: Publisher creates every publication's scratch compound file with `StgCreateStorageEx` and Windows XP's STGOPTIONS **version 2** (the block with `pwcsTemplateFile`), which Windows 2000's ole32 (5.0.2195.7034, 0x7CE2AF93) refuses with STG_E_INVALIDPARAMETER -- so no publication could be made at all. ExOle now takes version 2 as XP SP3's ole32 does (XP's checks in XP's order, then the genuine routine with the version-1 equivalent; the sector size reported back when opening; an EFS-encrypted template's encryption carried over -- Word passes the document as the template when it saves a 97-2003 file); the augmented ole32 redirects `StgCreateStorageEx` / `StgOpenStorageEx` (originals at ordinal-only aliases 1100/1101). Host: ExOle's checks against XP's own routines in the emulator, 113451 checks identical. Target: `test/stgoptstest.c` 25 identical verdicts on Windows XP SP3 and on Windows 2000 + ExWrapper (one documented difference: STGM_DELETEONRELEASE with an encrypted template is refused). Run #29: OFFDOC 20/20 -- Publisher creates, saves (.pub, PDF) and quits through automation; run #30: 23/23 with the saved publication and the 97-2003 Word and Excel files opened again (Word, Excel and Publisher open those compound files with version-2 blocks too). Details: DEFERRED_LOWLEVEL.md "Publisher cannot create a publication". |
| **Document round trips through automation (OFFDOC)** | **24 of 24 on W2K (2026-12-09, upgrade acceptance run #36; 23 of 23 in runs #30 to #34, 20 of 20 in run #29).** `diagnostics/OFFDOC.src.vbs` (OFFCHECK step 3b) drives Word, Excel, Access and Publisher as a macro would: create; save in the 2010 and 97-2003 formats and as PDF; reopen and check (the 2010 files, the 97-2003 Word and Excel files, the publication and -- since run #36 -- the Access database); quit; an Excel chart (GFX.DLL) last. Access's save is judged once its database engine has closed the file (the lock file gone): run #35's "access-save 0 bytes" was the test reading the size from the directory entry of a file the engine still had open -- the database itself was complete (286720 bytes, both rows). Run #36: "access-save 286720 bytes", "access-reopen" PASS. Run #28 introduced it: 15 of 17 -- Publisher (previous row) and Excel's PDF, which needs a printer on any Windows ("unknown printer (check your Control Panel)", 0x3EC); OFFCHECK now installs Windows 2000's own "Generic / Text Only" printer on FILE: for the run and removes it after. PowerPoint waits for DirectX 9.0c. |
| **XP-era functions Office looks up at run time (GetProcAddress)** | **FIXED + VALIDATED on W2K (2026-12-09, upgrade acceptance runs #32 and #33).** A tracer on kernel32!GetProcAddress's failure branch (run #31) listed every failed lookup of a whole run: besides names Windows XP lacks too, Office looks up three XP functions Windows 2000 does not export. **comctl32 SetWindowSubclass** -- MSO.DLL subclasses its windows through it in every application and got NULL, so those windows went without their subclass procedures; Windows 2000's comctl32 has the function (ordinal 410) but no name. The augmented comctl32 now exports Windows XP's 25 names for its ordinal-only functions (subclassing, DPA/DSA, MRU lists, Str_SetPtrW), each pointing at its own code -- the layout of XP's DLL -- and shell32 the name SHRestricted (ordinal 100); ExComctl's own implementations of those functions are gone (forwarders to comctl32: one implementation per process). **winspool IsValidDevmodeW/A** -- Word, Excel, PowerPoint and Publisher check a document's printer DEVMODE with it: new module ExSpool, Windows XP's checks reverse engineered from winspool.drv 5.1.2600.5512 (`test/host/exspool_hosttest.py`: 53116 cases identical to XP's code). `test/xpnamestest.c` 32/32 and `test/devmodetest.c` 27/27 on XP SP3 and the same on W2K (run #33: XPNAMES 58/58 with ExComctl's forwarders, DEVMODE 27/27); every other result as before. Details: DEFERRED_LOWLEVEL.md "Office 2010 looks XP-era functions up at run time". |
| **InfoPath: a directory object's security descriptor (activeds #29 / #30, ExAds)** | **FIXED + VALIDATED on W2K (2026-12-09, upgrade acceptance runs #37 and #38).** InfoPath (IPEDITOR.DLL, IPDESIGN.DLL) delay-loads `activeds.dll` ordinal 30, `SecurityDescriptorToBinarySD`, to read a directory object's nTSecurityDescriptor (does a distribution list hide its members?); Windows 2000's activeds has neither #30 nor #29 `BinarySDToSecurityDescriptor`, so the delay-load would end InfoPath. New module **ExAds**: Windows XP's own conversions, ported from activeds 5.1.2600.5512 (Windows 2000's #27/#28 differ: revision always 1, a NULL DACL where XP gives an empty one, the given ACE order, one lookup per ACE) -- XP's trustee lookups in XP's order, the built-in group names from the machine's own activeds (its language), the ACE builder, the canonical ACE order, the ACEs named in one LsaLookupSids -- on ADSI's own COM classes; activeds.dll joins the augmented set (22 DLLs) with `forward 29/30 pin`. Target: `test/adssdtest.c` -- 31 conversions (objects to binary SDs and back: object ACEs, defaulted flags, revisions and control bits, string SIDs, unknown names, built-in domain-controller groups, refused ACE types, a round trip) with the same result as Windows XP SP3's own activeds, hash for hash. Run #37 showed Windows 2000's SecurityDescriptor refusing a NULL owner or group (E_FAIL / E_ADS_BAD_PARAMETER) where XP's takes them: ExAds leaves a missing one unset (a new object reads back NULL, as XP's does). Details: DEFERRED_LOWLEVEL.md "InfoPath reads a directory object's security descriptor". |
| **Every XP-era program: functions the system DLLs export by name** | **FIXED + VALIDATED on W2K (2026-12-09, upgrade acceptance runs #40 and #41 and their uninstall checks).** A sweep of Windows XP SP3's exports against Windows 2000's (SP4 + Rollup 1 + IE6 SP1) plus the recipe found 252 XP names that an ExWrapper module implements but no augmented system DLL exported -- reachable by no program (MinGW-w64 programs that print need `msvcrt!__iob_func`). Each was compared with XP SP3's own code (Ghidra, with the user's XP SP3 / W2K SP4 symbol files, lab only): **shell32** gives 111 of Windows 2000's own ordinal-only functions XP's names (IsUserAnAdmin, the ILxxx functions, SHAlloc/SHFree, SHChangeNotifyRegister, ...), each proved the same function on both systems (same ordinal, W2K SP4's symbols through the .dbg OMAP, same argument bytes; 104/105 kept out, they differ); **shlwapi** names 11 genuine functions instead of forwarding them to ExShlwap -- whose SHAllocShared/SHLockShared lacked Windows' block header (a block from Explorer was read from the wrong place); **msvcrt** forwards 18 (`__iob_func` and the locale accessors, `_strtoi64`/`_strtoui64` and the `_aligned_*` family ported from XP, `_scprintf` & co. counting with msvcrt's own engine); **kernel32** GetSystemTimes / GetProcessHandleCount / CheckRemoteDebuggerPresent ported from XP (the old GetSystemTimes shared a static buffer between threads). The other implemented names are approximations of XP and stay unexported until ported. New forwarders continue the appended run (kernel32 880..882, not pinned at 1137). Tests: XPNAMES (every name at its ordinal, the shared memory across shell32/shlwapi, ID lists, ...) and the new XPEXP (imports every new msvcrt/kernel32 name, XP's answers). Details: DEFERRED_LOWLEVEL.md "Every XP-era program, not only Office". Windows XP SP3 (the reference): XPNAMES 159/159; XPEXP 45 of 46, the one difference the test's own (XP keeps the current locale handles in its locale block, not at the `__lc_handle` export: compared by value now). Host: the installer's augmenter 1406/1406, ExShlwap 437,881/437,881. Windows 2000, upgrade acceptance run #40: XPNAMES 185/185, XPEXP 46/46, every other on-target test as in run #39, 9 of 10 applications start (PowerPoint: DirectX 9.0c), OFFDOC 24/24; its uninstall check: "the machine is as Windows had it" (22 originals). Second round (msvcrt): `_wcstoi64`/`_wcstoui64` ported from XP's `_wcstoxq` with XP's `_wchartodigit` (the decimal digits of Arabic-Indic, Devanagari, Thai, fullwidth and twelve more scripts; before: ASCII only, no ERANGE), `_wtof` from XP's (wcstombs + atof), `_wcserror`/`__wcserror` aligned with XP's and exported, `_resetstkoflw` ported and exported; XPEXP gains the wide cases, the strerror family and a guard-page reset: Windows XP SP3 66/66 (XPNAMES 159/159); Windows 2000, upgrade acceptance run #41: XPEXP 66/66, XPNAMES 185/185, every other on-target test as before, 9 of 10 applications start, OFFDOC 24/24; its uninstall check: "the machine is as Windows had it" (22 originals). |
| **XP-era programs' imports, audited: ntdll's bsearch / RtlGetNtVersionNumbers, user32's DisableProcessWindowsGhosting, iphlpapi's ICMP echo functions** | **FIXED + VALIDATED (2026-12-09).** `tools/xp_program_import_audit.py` lists what a folder of programs imports (static and delay-loaded) that Windows 2000 + ExWrapper does not export. A first corpus of 980 x86 images from XP-supporting releases (Git for Windows 2.10.0, MPC-HC 1.7.13, CMake 3.13.4, Notepad++, WinMerge, PeaZip, Rufus, Python 2.7 extension wheels, ...; lab only) found Windows Vista functions in programs that no longer run on XP either (out of scope) and a few Windows XP gaps. Exposed now, each XP SP3's own code: **ntdll `bsearch`** (15 of Git's MinGW-w64 programs import it from ntdll) -- XP's C runtime algorithm, which probes and returns among equal keys unlike a textbook binary search (the version before was one); **ntdll `RtlGetNtVersionNumbers`** (Git's MSYS2 runtime msys-2.0.dll) -- the running system's version, KUSER_SHARED_DATA and ntdll.dll's file version, as XP's returns its own build's, whatever version a program was given in its PEB (the version before read the PEB); **user32 `DisableProcessWindowsGhosting`** (MPC-HC's crash reporter) -- Windows 2000 has no window ghosting; **iphlpapi's ICMP echo functions** (IcmpCreateFile/CloseHandle/SendEcho/SendEcho2/ParseReplies, the IPv6 three, register_icmp/do_echo_req/do_echo_rep) -- XP SP3's iphlpapi code in ExWsock (`exwsock_icmp.c`), the same driver requests as Windows 2000's icmp.dll with XP's handling of a request completed later. Host: `exntdll_xpexports_hosttest.py` 12,848 checks (XP's ntdll and the shipped ExNtdll in one emulator; the old bsearch fails 11,136), `exwsock_icmp_hosttest.py` 20,314 checks (XP's iphlpapi and the shipped ExWsock against a simulated TCP/IP driver), the augmenter 1406/1406. Windows XP SP3 (the reference): XPEXP 93/93, IPHLP 22/22 (pings of 127.0.0.1 synchronous, with an event and with an APC, Icmp6CreateFile ERROR_FILE_NOT_FOUND without IPv6). Windows 2000, upgrade acceptance run #42: XPEXP 93/93, IPHLP 22/22 (the same pings, ICMP served by ExWsock through the augmented iphlpapi, Icmp6CreateFile ERROR_FILE_NOT_FOUND as Windows 2000 has no IPv6 stack), XPNAMES 185/185, every earlier on-target test unchanged (AESPROV 20, FILECOPY 15, CRYPT32 26, FAULTREP 8, NLSINV 6, OLEAUTI8 6384/6384, CREDUI 21, STGOPT 25, DEVMODE 27, ADSSD 32, MDUMP 29, VERSION 25 + 54), OFFDOC 24/24, the start-up test 9 of 10 as before (PowerPoint: DirectX 9.0c), a graceful power-off; the uninstall check after it: the machine is as Windows had it. Still missing, from the same audit: uxtheme's ordinal 61 (OpenThemeDataEx) and IsThemeDialogTextureEnabled (next: ExUxTheme as XP's uxtheme in the classic style, from XP's code), user32's Raw Input (MPC-HC), advapi32's domain-credential functions (pywin32), kernel32 DebugSetProcessKillOnExit (Git's ldd.exe). Details: DEFERRED_LOWLEVEL.md "What XP-era programs import". |
| **uxtheme.dll as Windows XP's in the classic style (ExUxTheme, the fourth round)** | **FIXED + VALIDATED (2026-12-09, upgrade acceptance run #43 and its uninstall check).** The import audit found MPC-HC.EXE importing uxtheme's ordinal 61 (OpenThemeDataEx, by number only in XP) and pywin32's _winxptheme.pyd importing IsThemeDialogTextureEnabled. ExUxTheme is now Windows XP SP3's own uxtheme code as it runs with the Windows Classic style -- **Windows 2000's look stays the default: no visual style is ever loaded**: XP's export table (48 names at XP's ordinals, #43-#46 Classic*, #61 OpenThemeDataEx; the four Vista/7 names an earlier version carried are gone -- Office's setup.exe / osetup.dll / MSO.DLL resolve them at run time and call DrawThemeTextEx only with a theme active, the panning functions only on Windows 7), each function's argument checks before E_HANDLE, SetWindowTheme / EnableThemeDialogTexture's window properties at XP's atoms with WM_THEMECHANGED, DrawThemeParentBackground's WM_ERASEBKGND / WM_PRINTCLIENT handshake, the classic system values, EnableTheming's ThemeManager settings and policy, GetThemeDocumentationProperty with XP's theme parser. Three answers differ for Windows 2000's reasons (DrawThemeIcon E_FAIL without Common Controls 6.0, flat menus FALSE, no themeui to schedule). Host: `exuxtheme_hosttest.py` 26,370 checks against XP's uxtheme.dll, all equal. Windows XP SP3 (Themes service stopped): UXTHEME 69/69. Windows 2000, run #43: UXTHEME 69/69, every earlier on-target test unchanged (AESPROV 20, FILECOPY 15, CRYPT32 26, FAULTREP 8, NLSINV 6, OLEAUTI8 6384/6384, IPHLP 22, CREDUI 21, STGOPT 25, XPNAMES 185, XPEXP 93, DEVMODE 27, ADSSD 32, MDUMP 29, VERSION 25 + 54), the start-up test 9 of 10 as before (PowerPoint: DirectX 9.0c), OFFDOC 24/24, a graceful power-off; the uninstall check after it: the machine is as Windows had it. Details: DEFERRED_LOWLEVEL.md "Windows XP's uxtheme in the classic style". |
| **Direct3D 9 on Windows 2000 (PowerPoint): Windows XP's DirectX 9.0c core on Windows 2000's own kernel** | **FIXED + VALIDATED on W2K (2026-12-14, upgrade acceptance runs #45 to #47 and the uninstall check after #47): PowerPoint starts -- all 10 Office applications start -- and Word's WordArt gallery, which ended Word the moment it opened, works (it draws its style previews through Direct3D 9; `harness/run-wordart-gallery-check.sh`).** PowerPoint's GFX.DLL delay-loads `d3d9!Direct3DCreate9` with no handler; Direct3D 9 is part of Windows from XP SP2 on and was a user prerequisite here. Now: (1) `tools/xp_system_payload.py` takes XP SP3's own `d3d9.dll`, `d3d8.dll`, `d3d8thk.dll` (5.3.2600.5512) from the user's XP media into `xpsys\` and the installer installs them as shared files -- a copy a DirectX 8.1 / 9.0c redistributable put there is left as it is, unreferenced and unrecorded; (2) XP's `d3d8thk.dll` imports gdi32's `DdEntry1..56`, which **ExGdi** now provides (`exgdi_ddentry.c`, forwarded by the augmented gdi32): each enters Windows 2000 gdi32's own `int 2Eh` stub of the same win32k service -- Windows 2000's kernel has all 56, each numbered XP's minus 2 (table derived name by name from W2K SP4's gdi32 symbols and XP SP3's) -- after a once-per-process check of the loaded gdi32 (56 stubs with number and argument bytes, 15 anchor exports; anything else: every entry returns 0, Direct3D sees no DirectDraw driver); (3) XP's d3d9/d3d8 choose their kernel paths by the version they are told (Ghidra with XP's d3d9.pdb: SetVBSwapStatus, IsWhistler), and ExCompat gives PowerPoint Windows XP SP3, so **ExVersion** now answers a module whose export directory names it `d3d9.dll`/`d3d8.dll`, in a program given another version, the running system's own version (`exversion_system.c`: KUSER_SHARED_DATA, ntdll's build, the kernel's CSDVersion DWORD). Host: `exgdi_ddentry_hosttest.py` 2437/0 (XP's gdi32 vs the augmented W2K gdi32 + ExGdi in one emulator, the kernel played at both doors; a thread losing the claim to publish never waits), `exversion_hosttest.py` 70,181/0, `imageversion_hosttest.py` 52/0. Target: D3D9TEST.EXE (`test/d3d9test.c`: the kernel road through DdEntry15/41/20 and d3d8thk's OsThunks, Direct3D 9 and 8 against the machine's own display) XP SP3 20/20, W2K 20/20; VERSIONT.EXE with the new probe VERPRBD3.DLL XP SP3 24/24, W2K 29/29, and 73/73 with the program given XP SP3 (VERPRBD3.DLL, DllMain included, gets 5.0.2195 "Service Pack 4"). Details: DEFERRED_LOWLEVEL.md "Direct3D 9 on Windows 2000". |
| **Shipped code that assumed drive C: or wrote to COM1** | **FIXED + VALIDATED on W2K (2026-12-09, upgrade acceptance run #39 and its uninstall check).** A review of every shipped module for the rules (no fixed drive or Windows folder, nothing that only suits the test machines) found four places. **ExW2kSvc.dll** -- loaded by lsass -- was built with its lab trace switched on: every MSV1_0 logon (interactive, service and network alike) appended its type and account name to `C:\MSVLOG.TXT`, a file that grew with each logon and told any reader who logged on; the switch is now off in every build (`-DEX_MSV_DEBUG=1` only for a lab run, and then into `<Windows folder>\Debug`). **ExSpoof.exe** wrote its log to `C:\ExSpoof.log` (and used an invalid handle when that failed): now `%TEMP%\ExSpoof.log`. **The installer's silent mode** sent its whole transcript to COM1 -- on a real machine COM1 may drive a UPS, whose serial protocol takes single letters as commands (and some cables use the transmit line as the turn-off signal), so an unattended install could switch the machine off half-way: the transcript now goes to `%SystemRoot%\ExWrapperSetup.log` (every run, GUI or silent, appended in UTF-16 after a header with the run's kind and time, as Windows 2000's own updates log there; `%TEMP%` without the rights), and to COM1 only with `/serial` (the test machines' install and uninstall batches pass it). Its last-resort Program Files folder was `C:\Program Files`: now the localized `ProgramFilesDir` value, then the system folder's drive. The lab-only traces of ExAdvapi (`C:\LSAHIT.TXT`) and the catalog diagnostics' default paths (`C:\WINNT\...`, `E:\...`) derive their folders too. Run #39: `GAES3-SETUPLOG install-runs=1`; every on-target test as in run #38 (AESPROV 20/20, FILECOPY 15/15, CRYPT32 26/26, FAULTREP 8/8, NLSINV 6/6, OLEI8 6384/6384, IPHLP 8/8, CREDUI 21/21, STGOPT 25/25, XPNAMES 58/58, DEVMODE 27/27, ADSSD 32/32, MDUMP 29/29, VERSION 25/25 and 54/54, `/dstatus` OOB_GRACE 0x4004F00C, 9 of 10 applications start, OFFDOC 24/24); the guest powered itself off. The uninstall check on that machine: "the machine is as Windows had it" (22 originals) and the log keeps the uninstall's run (`UCHECK-SETUPLOG uninstall-runs=1`). Seen once in run #39 (runs #35 to #38: it closed): the start-up test ended OneNote after asking it to close, while PowerPoint's error reports kept opening their dialog -- explained and fixed in the row "The test machine did not always power off" below; PowerPoint's crash itself is the missing DirectX. |
| **The test machine did not always power off at the end of a run** | **FIXED + VALIDATED (2026-12-09, upgrade acceptance run #41).** Some acceptance runs ended with "guest did not power off" (runs #39 and #40 among them) and qemu stopped by force. The harness now keeps the screen of a guest that does not power off: run #40's showed PowerPoint's window behind Office's error report ("Microsoft PowerPoint has encountered a problem and needs to close"), which holds up Windows' shut-down while it is open. The chain, from the start-up test's log: PowerPoint crashes at start without DirectX 9.0c (the user's prerequisite); Office's crash reporter DW20.EXE (its dialog 133 in DWINTL20.DLL) shows "Recover my work and restart Microsoft PowerPoint" checked; the start-up test answered the dialog with that box checked, so PowerPoint started again, crashed again and opened a new report -- eight more during the next applications' tests in run #40 -- and whether one of them was open at the power-off was a matter of timing. Not ExWrapper's: the start-up test (`test/officesmoke.c`) now clears a foreign dialog's checked check boxes before answering it (BM_SETCHECK, then the BN_CLICKED notification a click sends, through SendMessageTimeout so a hung dialog cannot stop the test) and names each one it clears. Run #41: one report, "cleared check box '&Recover my work and restart Microsoft PowerPoint'", PowerPoint gone, no further report during the other applications' tests, and the guest powered itself off three seconds after the request. Details: DEFERRED_LOWLEVEL.md "The test machine that did not power off". |
| **Office's modules outside Office: Explorer, sending mail (ExVersion)** | **FIXED + VALIDATED on W2K (2026-12-09, upgrade acceptance runs #35 and #36).** Office 2010's modules check the Windows version when they load, and programs that are not Office load them: SharePoint Workspace's shell extension GROOVEEX.DLL refused Explorer (DllMain FALSE below Windows XP SP3: STATUS_DLL_INIT_FAILED, run #34's load trace), and any program sending mail through Simple MAPI with Outlook as the mail client ended with 0xC06D007E -- OLMAPI32.DLL delay-loads MSO.DLL, whose DllMain wants Windows XP (ERROR_DLL_INIT_FAILED). ExCompat's version is a whole program's (its PEB) and cannot be given to Explorer or a mail-sending program. New module **ExVersion**: the augmented kernel32 forwards GetVersion, GetVersionExA/W and VerifyVersionInfoA/W to it (Windows 2000's own at ordinal-only aliases 1132..1136), and it answers by the module that asks (the image the call returns to): a program given another version keeps it in every module; a module of the product the AppCompat **module entry** names (`* = 5.1.2600.3 product=14`, `ExCompatCfg /preset office2010`) sees that version; everything else Windows 2000's own -- with Windows XP's rules reverse engineered from XP SP3's ntdll and kernel32 (RtlVerifyVersionInfo looks at the suite only for VER_SUITENAME and reads 0 for two fields of an unmarked mask; RtlGetVersion's workstation rule; GetVersion's packing). ExCompat's VerifyVersionInfoW redirect corrected to the same rules (Windows 2000's RtlGetVersion does read the PEB) and stepping aside for ExVersion. Host: `exversion_hosttest.py` -- 22,462 requests with the same status as XP's own ntdll, then the shipped DLL beside Windows 2000's and XP's kernel32 in one emulator; 43,399 checks in all, 0 failures (10 of 10 mutants of the rules caught). Target: `test/versiontest.c` 20/20 on XP SP3; on W2K VERSION 25/25 and 54/54 with the program given XP SP3 -- MSO.DLL and GROOVEEX.DLL load in a program that is not Office, `MAPILogon` returns 0. Details: DEFERRED_LOWLEVEL.md "Office's modules outside Office". |
| **Error reports without a minidump (DW20.EXE, faultrep.dll)** | **FIXED + VALIDATED on W2K (2026-12-09, upgrade acceptance run #26): Office's crash reporter now says "We have created an error report that you can send" for PowerPoint's (DirectX) crash.** Windows 2000's dbghelp.dll (5.0.2195) has no `MiniDumpWriteDump` / `MiniDumpReadDumpStream`, so DW20.EXE ("Failed to get minidump") and Windows XP's faultrep.dll (which Office's ink analysis imports) reported without a minidump. New module **ExDbghelp** = Windows XP SP3's minidump writer and reader (dbghelp 5.1.2600.5512 reverse engineered, with the live-system provider XP's dbghelp itself uses on Windows 2000), forwarded by name from the augmented dbghelp.dll. The same file, byte for byte, as Windows XP's dbghelp.dll on Windows 2000: `test/minidumptest.c` compares 26 cases with XP's own DLL on the target (the only difference ever seen is the x87 pointers Windows 2000's GetThreadContext changes between calls, which XP's two dumps differ in too); `test/host/exdbghelp_hosttest.py` holds all 2048 dump types, the callbacks and every failure path to a model of XP's rules (281 checks; 23 of 24 mutants caught, the 24th equivalent). The uninstall restores dbghelp.dll. Details: DEFERRED_LOWLEVEL.md "Windows XP's minidump writer". |
| **SharePoint Workspace (GROOVE.EXE) exit -5** | **FIXED + VALIDATED on W2K (2026-12-08, upgrade acceptance run #11).** Office's document cache CSI.DLL copies files with Windows XP's `COPY_FILE_ALLOW_DECRYPTED_DESTINATION`, which the Windows 2000 copy engine refuses (bit 0x8 is one of its private flags); CSI.DLL's exception made GROOVE.EXE `TerminateProcess(-5)`. ExKernel's `CopyFileExW/A` (`exkernel_filecopy.c`) honour XP's flag set; the augmented kernel32 forwards both to it and keeps the originals at ordinal-only aliases 1100/1101. FILECOPY.EXE 15/15 on W2K. GROOVE.EXE then got further and stopped with Office's crash report (exit 2): next row. |
| **SharePoint Workspace (GROOVE.EXE) exit 2 -- VT_UI8 refused** | **FIXED + VALIDATED on W2K (2026-12-08, upgrade acceptance run #13): SharePoint Workspace STARTS** ("Opening - Microsoft SharePoint Workspace", its notification-area icon, no crash report). Root cause (gdb + Ghidra): GROOVE's VariantClear wrapper got DISP_E_BADVARTYPE for a **VT_UI8** VARIANT -- Windows 2000's oleaut32 has no 64-bit integer VARIANTs at all -- and GROOVE treats that as fatal (0xE0000002, `TerminateProcess(2)`). New module **ExOleaut** = Windows XP's VT_I8/VT_UI8 OLE Automation from XP SP3 RE: the 55 conversion entry points (XP's ordinals), XP's VariantClear/Copy/CopyInd/ChangeType(Ex) and SafeArray handling of the two types (redirects with the originals at ordinal-only aliases 1100..1122), every vector recording its element type as on XP (GROOVE imports SafeArrayCreateVector + SafeArrayGetVartype), XP's DispCallFunc for 64-bit arguments and results, SetOaNoCache. Held to XP's own DLL by OLEI8.EXE in one process: 6384 cases identical (upgrade acceptance run #14, with DispCallFunc; 6350 in run #13), 45 checks of the five corrected XP defects pass. Also corrected: ordinal 327 is SetOaNoCache (earlier releases mapped it to VarDateFromUdateEx -- wrong, see DEFERRED_LOWLEVEL.md, Mypal). After its splash it shows the first-run Account Configuration Wizard (next row). |
| **SharePoint Workspace account creation -- "Property name is invalid."** | **ROOT CAUSE FOUND (2026-12-08): Windows 2000's MSXML 3.0 is older than XP's -- a Microsoft prerequisite.** After the start-up fixes, GROOVE.EXE shows its first-run Account Configuration Wizard; Finish fails with "Property name is invalid." (0x80004005). gdb trace: MSXML message 0xC00CE21D raised in msxml3.dll for GROOVE's `setProperty("MaxElementDepth")` -- its XML document factory (0x2e346248, 60 callers) creates MSXML 3.0 documents and sets ProhibitDTD + MaxElementDepth. Windows 2000 SP4 has MSXML 3.0 SP5 (8.50.2162.0, no MaxElementDepth); XP SP3 has 8.90.1101.0. Microsoft's MSXML 3.0 update for Windows 2000 SP4 (KB955069, MS08-069) provides it: OFFICE_INSTALL.md section 2a. Test lab: XP SP3's msxml3.dll (with its msxml3r.dll beside it -- it loads that from its own folder and does not load without it) registered from the data disk stands in for it -- with it the wizard gets past this error and stops later: "Account Creation Failure -- An account could not be created." (next row: fixed). |
| **SharePoint Workspace account creation -- "An account could not be created."** | **FIXED + VALIDATED on W2K (2026-12-08, upgrade acceptance run #15 + the wizard on that system): the account is created and SharePoint Workspace opens its Launchbar.** gdb trace: the wizard's `catch (...)` (GROOVE.EXE 0x2e611477) caught a GCError E_INVALIDARG thrown at 0x2e5a513d when `CryptProtectData(&secret, NULL description, ..., CRYPTPROTECT_UI_FORBIDDEN)` (GROOVE's DPAPI wrapper 0x2e1a3b11) returned FALSE. Windows 2000's crypt32 (5.131.2195.6926, 0x7c744955) requires `szDataDescr`; XP's (0x77a8b942) replaces a NULL one with `L""`. New module **ExCrypt** (`modules/excrypt/`): the augmented crypt32 (crypt32 joins the system DLL set; WFP catalog 23 members) redirects `CryptProtectData` to it, the genuine routine at alias 1100. Run #15: CRYPT32 13/13 (routing, the genuine routine still refusing NULL, round trips with empty / given description, entropy, LOCAL_MACHINE, the refusals). ExCrypt also has XP's `CryptBinaryToStringA/W` + `CryptStringToBinaryA/W` (MSO.DLL delay-imports the W pair), held to XP's own crypt32 in an emulator: 51886 cases, 0 different apart from two corrected XP defects; run #16: CRYPT32 26/26 (the four conversions through crypt32, XP's exact texts). Offline the Launchbar reports "Cannot contact provisioning server." (no network, as anywhere). |
| **Office's ink components cannot load -- msvcp60.dll** | **FIXED + VALIDATED on W2K (2026-12-08, upgrade acceptance run #17).** OneNote calls `LoadLibraryExW(INK\INKOBJ.DLL)` four times at every start, each failing with error 126: INKOBJ.DLL, INKDIV.DLL and the pen input service wisptis.exe import **msvcp60.dll** (the Visual C++ 6.0 C++ runtime), which every XP has in system32 and W2K does not ship. A whole Microsoft runtime, so -- like GDI+ -- it comes from the user's XP SP3 media: `tools/xp_system_payload.py` -> `build/xp_system/` -> package `xpsys\` -> installer step 1c (`InstallXpSystemFiles`), as a **shared DLL**: a same-or-newer copy another program installed is kept, an older one updated, ExWrapper's use counted under `SharedDLLs`, the uninstaller removes it only when no user remains. All 96 of its imports exist on stock W2K; not WFP-protected. Run #17: "msvcp60.dll 6.2.3104.0 ... Done", byte-for-byte in phase B, SharedDLLs = 1, `OFFSMOKE /load INKOBJ.DLL` OK. |
| **System DLLs: one language, one update level (design)** | **FIXED + VALIDATED on W2K (2026-12-08, upgrade acceptance run #19).** The package used to ship 18 system DLLs built from the lab's own installation (US English, SP4 + Rollup 1) and replace the user's with them -- wrong language on a localized Windows 2000, newer fixes lost. Now it ships only `sysaug\sysdlls.recipe` (the export-table edits, `tools/sysdll_recipe.py`) and the installer augments the machine's OWN DLLs (`exaugment.c`; on an upgrade from the backed-up originals), makes Windows File Protection trust them with a catalog signed under a root created for that one installation (`exlocaltrust.c` + `excatalog.c`: CryptoAPI ephemeral 2048-bit keys, destroyed right after signing; `exwrapsys.cat`, root thumbprint recorded for removal), and swaps them in as before. Also fixed: a second run before the restart would have queued the kernel32/ntdll boot swap twice (unbootable). Run #19: all 18 augmented on the machine and accepted by WFP after the restart (`GAES3-SYSAUG-COUNT 18`, no DIFFERS); AESPROV 20/20, FILECOPY 15/15, CRYPT32 26/26, OLEI8 6384/6384, 9 of 10 apps. The uninstaller now puts Windows' originals back into dllcache too (next row). |
| **Uninstall left a Windows that no longer started** | **FIXED + VALIDATED on W2K (2026-12-08, the uninstall check after upgrade acceptance run #20).** The first uninstall check ended in STOP 0x4C / c000021a at every boot: the augmented DLLs were still in system32, forwarding into the ExKernel.dll the same restart deleted, and the backups were gone. Root cause, reverse engineered from Windows 2000's smss.exe: the Session Manager checks every PendingFileRenameOperations entry against WFP's protected list (sfcfiles.dll) and, for a protected TARGET, DELETES the source instead of moving it -- unless `Session Manager\AllowProtectedRenames` is set for that one boot. Fix: the uninstall stages Windows' originals first (nothing changes if that fails), removes shortcuts/resident/services/LSA package, puts the originals back LIVE (renames: the file in use aside, the staged one into its name) into dllcache and system32, and only then removes ExWrapper's files; the replacement primitive is transactional (a name is never left empty); restart-time moves onto protected files set AllowProtectedRenames; `ExUnregisterServiceAuthPackage` (new ExW2kSvc export) takes ExW2kSvc out of lsass's list; the install record goes with its subkeys; SFCDisable (0xFFFFFF9D, written by earlier versions, useless on W2K SP4) goes back to 0 and is no longer written. Host: `exsvcauth_hosttest.py` 48/0. Run #20 (same results as #19, 9 of 10 apps), then `harness/run-uninstall-check.sh` with the uninstaller Add/Remove Programs runs: 23 files put back, Windows restarts and logs on, 18 originals byte-identical in system32 and dllcache, Windows Installer files identical to the clean master, nothing of ExWrapper left in files or registry -- "RESULT: the machine is as Windows had it". |
| **OneNote crash report on closing** | **FIXED + VALIDATED on W2K (2026-12-08, upgrade acceptance run #18).** Runs #11-#17 showed "Microsoft OneNote has encountered a problem" each time OneNote closed after creating its first notebook. Caught system-wide (`harness/capture_crashes.py`): an access violation at fpsrvutl.dll+0x88470 inside ExitProcess -- fpsrvutl.dll's static destructor releases two MLang objects at its DLL_PROCESS_DETACH, after **Windows 2000's mlang.dll (5.0) destroyed the private heap holding them** in its own detach (XP's MLang 6.0 has the same detach code but never creates that heap: its objects come from msvcrt malloc and outlive every detach). Fix (ExKernel `exkernel_shutdown.c` + ExNtdll): kernel32's call to ntdll!LdrShutdownProcess is interposed so `RtlDllShutdownInProgress` turns TRUE at XP's point, before the first detach; Windows 2000's mlang.dll gets its HeapDestroy import routed (in memory) to a routine that leaves the heap to the ending process during termination and destroys it as always otherwise. Host test 208/0; run #18: OneNote closes cleanly, 9 of 10 apps start. |
| **OneNote "initial sections" location blank** | **NO LONGER SEEN since run #12.** Upgrade runs #3-#5 showed "OneNote cannot create all of the initial sections in the following location: [empty]"; since run #12 OneNote creates its notebook (previous row). |
| **SCM event 7005 at osppsvc start** | **NOT SEEN in upgrade acceptance run #26 (2026-12-09):** its System event log, exported after `OSPP.VBS /dstatus` and every application start had started osppsvc, holds only the event log service's own events; osppsvc now runs under ExWrapper's Service Account Host and the account's ProfileList entry has the values Windows 2000's userenv reads (RefCount, CentralProfile, ProfileLoadTime). Earlier (2026-12-07): "LoadUserProfile failed: file not found" for the NetworkService service, non-blocking. (Also fixed then: ProfileImagePath was a hard-coded English path → now derived from `ProfilesDirectory`.) |
| **Installer package** | **Rebuilt 2026-12-07.** Production modules only (it used to ship the HANDLER_PAUSE ExRpcrt4 + diag/trace DLLs); upgrades remove those diagnostic DLLs; ExSpoof now built reproducibly (`build-gui.sh`). Tests go through the installer (`vm/run-aesprov3.sh`/`run-aesprov4.sh`). |

### Error 1920 — SOLVED
Root cause: the W2K Service Control Manager launches services via
`CreateProcessAsUserW`, which runs `kernel32!BasepIsImageVersionOk` in **services.exe's own**
address space. `osppsvc.exe` is PE subsystem 5.1 (XP); ExCompat only relaxes that loader gate
in processes that are opted in (spoofed, or listed in `HKLM\SOFTWARE\ExWrapper\LoaderRelax`).
services.exe was in neither, so it rejected 5.1 osppsvc with `ERROR_BAD_EXE_FORMAT`.
**Fix:** opt services.exe into `LoaderRelax` (registry only, permanent, applied from the
installer). osppsvc imports USER32 so it gets ExCompat via AppInit automatically. Validated at
the gate level (fresh RAM dump shows services.exe RELAXED) and end-to-end (the installer now
reaches 25004, i.e. past 1920, every run).

### Error 25004 — FIXED (2026-12-07): Windows 2000 has no CryptoAPI PROV_RSA_AES provider

> **RESOLVED.** osppsvc's license engine calls `CryptAcquireContextW(..., PROV_RSA_AES, VERIFYCONTEXT)`;
> W2K has no type-24 provider (captured live: `NTE_PROV_TYPE_NOT_DEF` at osppsvc.exe+0x2a94f4), so no
> license signature verified and the product-config collection stayed empty. ExAdvapi now provides
> PROV_RSA_AES (see README / DEFERRED_LOWLEVEL.md B13); confirmed in run #3 (`Installing PIDKEY` →
> `Starting ConsumeRight` → `InstallExecute` returns 1). The notes below are the diagnostic history.

#### History — the investigation before the root cause was found

> **CURRENT STATE (2026-12-07) — supersedes the version-spoof notes below.**
> - **Not a cache/pollution problem** — a full clean-state reinstall (entire SPP store +
>   Office + registry wiped first, all paths run-time-derived) reproduces 25004 with the
>   product-config collection `[this+0x48]` still NULL.
> - **OS-version doubly eliminated** — the validator runs *inside* `OSPPSVC.EXE` (pid 0x3e4,
>   proven by a TEB→PEB→ImagePathName walk at the breakpoint), and that process's PEB is
>   XP 5.1.2600. It sees XP and still builds an empty collection.
> - **Config loader is Microsoft _Warbird_** (`FUN_6f08241f` is a runtime decrypt/anti-tamper
>   stub) — static RE is impossible by design; GDB + RAM dumps are the way through.
> - **Nothing is missing on disk** — `CAInstallSppPlugin` succeeds and `CAInstallLicenses`
>   installs the licenses (`tokens.dat` + `cache.dat` present) *before* the proof-of-purchase
>   step logs `HResult: 0xc004f050`.
> - **Reload-timing hypothesis REFUTED (`vm/run-pass2.sh`).** The idea was that osppsvc caches
>   an empty config DB at service start (demand-started to service the license *installs*) and
>   never reloads before the same-session PoP. Test: boot a machine whose `tokens.dat` already
>   holds the configs (from a prior attempt) and re-run licensing, so a freshly-started osppsvc
>   reads them. **Result: collection STILL NULL** — so a fresh osppsvc that reads the
>   already-installed configs *still* fails. Not a timing problem.
> - **Current lead (H2): the W2K config load/parse itself diverges.** osppsvc reads `tokens.dat`
>   (configs present) but builds an empty collection on W2K. Prime suspects: signature
>   verification of the signed configs (SHA-256/RSA via the ExBcrypt CNG shim), the XrML/XML
>   parse (cf. the setup log's `XML document load failed ... HResult: 0x1`), or a diverging
>   registry/file read at enumerate. Next: a **startup** trace of osppsvc (the load happens at
>   service start, before the validator) — registry (`vm/capture_regtrace.py`) + crypto
>   (ExBcrypt `-DEXB_TRACE`).
> Full technical detail in `DEFERRED_LOWLEVEL.md` § "Office 2010 SPP ... 25004".

> **CORRECTION (2026-12-04) [SUPERSEDED — OS-version is now eliminated, see above]:** An earlier note this session called 25004 "solved." That was
> **premature and is retracted.** 25004 **still reproduces** with `/set osppsvc.exe xpsp3`
> applied — the install's own dialog shows *"Error 25004 … (System error: -1073418160)"* =
> `0xC004F050`. The ~684 MB that had been written is the **normal pre-PIDKEY file staging**, and
> the absence of `GOFFICE-SETUP-RETURNED` was setup **blocked on the modal 25004 dialog**, not
> proceeding past it. What follows is the working **hypothesis**, not a confirmed fix.

**Hypothesis:** `osppsvc.exe` runs **un-version-spoofed** (it saw real W2K 5.0.2195). The SPP
service is demand-started by the SCM — it is *not* a child of `setup.exe`, so it inherits
neither spoof path: not the `_COMPAT_VER_NNN` environment variable (ExKernel `GetVersionExW`,
which only `setup.exe`'s own children inherit) and not the ExCompat PEB stamp (which needs a
per-exe `HKLM\SOFTWARE\ExWrapper\AppCompat` entry). `GOFF4.BAT` issued `/relax osppsvc.exe` but
never `/set osppsvc.exe xpsp3`, so no version entry existed for it. `OSPPOBJS.DLL` (which itself
imports `GetVersion` / `GetVersionExW`) then built an **empty** product-config collection on the
5.0 version → `[this+0x48]` NULL → `0x80041023` → `0xC004F050` → 25004. (This is why the
collection was empty — the NULL `[this+0x48]` proven by the earlier live capture was the
*symptom*; the un-spoofed version was the *cause*.)

**Fix (no patch, no stub — the designed per-exe compat mechanism, simply applied to osppsvc):**
`ExCompatCfg /set osppsvc.exe xpsp3`. `osppsvc` imports USER32, so the already-enabled ExCompat
resident (AppInit_DLLs) injects at service start, finds the entry, and stamps osppsvc's PEB to
XP 5.1.2600 — so osppsvc's (and OSPPOBJS's) `GetVersionEx` reports XP and the config loader
would build a non-empty collection. **STATUS: NOT confirmed.** The `/set osppsvc.exe xpsp3` entry
does save (ExCompatCfg `/status` lists `osppsvc.exe -> 5.1.2600.3`), but 25004 still occurs, so
that entry **alone is not sufficient**. The open question is whether ExCompat actually **stamps
osppsvc's PEB to XP at run time**: a live PEB read was attempted but osppsvc had already exited
(SPP idle-stop), so its PEB was gone (6 stale name hits in RAM, no live process).

**Next step — GDB capture (decisive):** break on `GetVersionExW` (augmented kernel32 /
ExKernel), filter to osppsvc's CR3 (identify via the PEB command line, see `capture_pebid.py`),
and read both the value returned and osppsvc's PEB OS-version fields:
- if osppsvc sees **5.0** → the ExCompat PEB stamp is not reaching the service; fix the delivery
  (AppInit injection into osppsvc / timing) — the hypothesis may still be right.
- if osppsvc sees **5.1** and still builds an empty collection → the **version hypothesis is
  wrong**; the empty-collection cause is elsewhere (re-open the store-read/parse investigation).
Note ExKernel's `GetVersionExW` spoof keys on the `_COMPAT_VER_NNN` **environment variable**
(exkernel_verlie.c:146), which a SCM-launched service does **not** inherit — so for osppsvc the
spoof must come from the ExCompat PEB stamp.

> **RESULT (2026-12-04) — version ELIMINATED.** Froze the VM with osppsvc alive during PIDKEY
> and read its PEB from physical RAM: `EPROCESS=0x5af2b00 CR3=0x305eb000 PEB=0x7ffdf000`,
> **OS version 5.1.2600 (XP), platformId 2.** So the ExCompat AppInit self-patch *does* stamp
> the SCM-launched osppsvc's PEB to XP (the `CreateProcessAsUserW` gap did not matter). osppsvc
> sees XP and **still** builds an empty collection → **the OS version is not the cause of
> 25004.** (`/set osppsvc.exe xpsp3` is correct and harmless, but is not the fix.) Scan note:
> EPROCESS `ImageFileName` is uppercase `OSPPSVC.EXE`.
>
> **Direction now:** missing-export, COM, and version are all excluded; the store is populated;
> static RE is blocked. The collection `[this+0x48]` is NULL = *never built*, so osppsvc
> enumerated **no** product-configs. Leads: (a) SPP product-config/plugin registration absent or
> too late on W2K (`HKLM\...\OfficeSoftwareProtectionPlatform` observed empty at 25004); (b) a
> statically-imported shim returns a W2K-wrong value that drops configs in the obfuscated parse
> (GetUserGeoID / GetTokenInformation / _vsnwprintf / SystemFunction036 / GetModuleHandleExW —
> the user's "all locales" emphasis points at GetUserGeoID/region first); (c) the definitive
> user-suggested route — a W2K-vs-XP GDB compare of the config-build at `0x6f07c056` /
> `0x6f08241f` (xp.img was deleted for disk space; rebuildable from `work/xpiso_re/*.iso`).

---

#### Diagnostic history (how the empty collection was first proven)
At "Installing PIDKEY", setup fails with **25004 / `SL_E_INVALID_PRODUCT_KEY` (0xC004F050)**.
A live GDB capture during the real installer (HW breakpoint at OSPPOBJS validator dispatch
`0x7c056`, hit 16×) proved the validator's in-memory product-config collection
**`[this+0x48]` is NULL on every hit** (`[this+0x40..0x68]` all zero). The pkeyconfig
product-configs are **never loaded** into osppsvc's validator cache on W2K → the matcher finds
zero candidate groups → `0x80041023` → `0xC004F050` → 25004.

Three things pinned down this session:
1. **Key-independent.** config.xml has no `PIDKEY`; `GOFF4.BAT` writes an `OIC.XML` with none
   either, so setup auto-applies the **GVLK** (KMS client key) for ProPlus — and even that
   fails. So this is the config load, not a bad key. Fixing it fixes activation for any key.
2. **Static RE is blocked by OSPP anti-tamper.** `rea decompile` shows the validator dispatch
   `FUN_6f07c056` → final matcher `FUN_6f07be7f`, and `this` is built by `FUN_6f08241f`
   (called from `FUN_6f07c16d`; the decompiler's `this=0` is a missed `ecx=eax`).
   `FUN_6f08241f` is a whitebox transform (LCG `*0x343fd+0x269ec3`, VirtualAlloc'd scratch
   pages, XOR-keyed byte permutation) — not statically interpretable.
3. **Crypto is excluded at runtime** (prior finding): across the whole failing run there is
   zero `CryptImportPublicKeyInfoEx2`, zero `BCryptVerifySignature` — OSPPOBJS bails early on
   the empty collection, before any crypto. So the failure is upstream of signature checks:
   the pkey→SKU hint lookup returns empty despite the populated store.

**Store is confirmed populated on W2K:** `TOKENS.DAT` (~2.4 MB, holds `sl.PKEYCONFIG.SIGNED`
+ product licenses) and `Cache\CACHE.DAT` are written to
`%CommonAppData%\Microsoft\OfficeSoftwareProtectionPlatform\`. So the data the load needs is
on disk; the step that reads it into the in-memory config cache is what fails/skips on W2K.

---

## 3. CURRENT ACTION — the Office 2010 applications (2026-12-08)

Run #5 installed Office through the pure installer build; every application then stopped on
MSO.DLL's version gate. Run #6 (`harness/run-acceptance.sh --upgrade`, master
`w2koffice-run5.img`, data disk refreshed from `exwdata-run5.img`) upgraded ExWrapper through
the installer (which now also mirrors XP SP3's GDI+ / SystemCompatible assemblies into
`%SystemRoot%\WinSxS`) and ran OFFSMOKE.EXE: **tested=10 started=8 failed=2** (PowerPoint:
DirectX 9.0c absent, a user prerequisite; GROOVE.EXE: exit -5). XP's WMI utility classes
(WbemDefPath / WbemQuery), which `OSPP.VBS /dstatus` needs, are now implemented
(`modules/exwmiutils`, installed into `system32\wbem` and registered by the installer;
byte-identical to XP's DLL on the comparative test). Upgrade acceptance run #7 (same procedure
as below, 2026-12-08): the installer deployed and registered `wbem\wmiutils.dll`, and
`OSPP.VBS /dstatus` works -- "OfficeProPlus-KMS_Client edition", "---OOB_GRACE---",
0x4004F00C, 30 days of grace (no KMS host in the VM) -- with the applications unchanged
(tested=10 started=8 failed=2); run #8 repeated it with the final DLL (factory lifetime, casing
fallback) -- same result. Upgrade acceptance runs #9 and #10 (2026-12-08): the applications'
own license check works -- the PROV_RSA_AES provider is system-wide and has HMAC (see the table);
no application shows "cannot verify the license" any more and Word's caption is clean; OFFSMOKE
now names the controls of dialogs that have no static text (that is how InfoPath's dialog turned
out to be its "requires Internet Explorer 6" prerequisite question). Upgrade acceptance run #11
(2026-12-08): GROOVE's exit -5 is fixed (Windows XP's CopyFileEx flags, see the table;
FILECOPY.EXE 15/15); SharePoint Workspace then stopped later with Office's crash report (exit 2).
Upgrade acceptance run #13 (2026-12-08): that is fixed too -- Windows XP's 64-bit integer OLE
Automation (ExOleaut, see the table); **9 of 10 applications start**, SharePoint Workspace
included, and OLEI8.EXE (XP's own oleaut32 against the installed one, 6350 cases) passes.
Run #14 added XP's DispCallFunc (OLEI8 6384/6384). SharePoint Workspace's first-run wizard then
needed MSXML 3.0 SP9 or later (a Microsoft prerequisite, KB955069; the test lab registers XP
SP3's msxml3.dll + msxml3r.dll from the data disk) and Windows XP's CryptProtectData (ExCrypt,
run #15: CRYPT32 13/13): **it now creates the account and opens its Launchbar**. Run #16 adds
ExCrypt's string conversions (MSO.DLL's CryptBinaryToStringW / CryptStringToBinaryW).
Run #17 adds Windows XP SP3's msvcp60.dll from the user's media (Office's ink components:
INKOBJ.DLL failed to load at every OneNote start), installed as a shared DLL (SharedDLLs count).
Run #18 adds Windows XP's process-shutdown semantics (ExKernel `exkernel_shutdown.c`):
`RtlDllShutdownInProgress` from kernel32's LdrShutdownProcess on, and Windows 2000's MLang heap
kept to the end of a terminating process -- **OneNote closes without the crash report**.
Run #19 makes the package language- and update-level-neutral: the installer augments the
machine's OWN system DLLs from the package's recipe and makes WFP trust them under a root of
that one installation (DEFERRED_LOWLEVEL.md, "the shipped system DLLs carried one language ...").
Run #20 carries the reworked replacement primitive (staged, then renames only), and the
uninstall check on the machine it left passes: the uninstall restores every original live and
removes everything else, and Windows starts again exactly as it was (DEFERRED_LOWLEVEL.md,
"the uninstall left a Windows that no longer started").
2026-12-09: Internet Explorer's feature control (XP SP2's `CoInternetSetFeatureEnabled` family,
which Outlook's Social Connector imports) is implemented as XP SP3's urlmon.dll has it (new module
ExUrlmon; the recipe now augments URLMON.DLL), and ExShlwap's SHRegGetValueW/A became XP SP3's
exact algorithm (ExUrlmon reads the registry through it as XP's urlmon does); both are held to
XP's own DLLs in the emulator (`test/host/exshlwap_hosttest.py`, `exurlmon_hosttest.py`). Internet
Explorer 6 SP1 is now a hard prerequisite of the installer (exit code 7; its urlmon.dll has
InfoPath's CreateURLMonikerEx). The uninstaller restores a backup only while system32 still holds
ExWrapper's version (an Internet Explorer update installed later stays) and refuses to run before
the install's own restart. Test lab: `harness/make-ie6sp1-master.sh` makes
`w2kinstall/w2kclean-ru1-ie6sp1.img`. Fresh acceptance run #21 on that master (2026-12-09): the
installer augmented all 19 recipe DLLs, Internet Explorer 6 SP1's shlwapi and urlmon included;
Office installed; 9 of 10 applications start (PowerPoint: DirectX 9.0c); the uninstall check on
the machine it left: "RESULT: the machine is as Windows had it" (19 originals, Internet Explorer
6 SP1's shlwapi/urlmon back byte for byte; the Windows Installer files Windows' own).
`w2kinstall/w2koffice-run21-ie6.img` keeps that machine (ExWrapper + Office + IE6 SP1) as the
master of later upgrade runs, with its data disk `exwdata-ie6.img`.
2026-12-09: Windows XP's error reporting for Office's ink analysis (IACOM2.DLL imports
`faultrep.dll!ReportFault`): XP SP3's `faultrep.dll`, `dwwin.exe`, `dumprep.exe` join the xpsys
payload (shared files) with the event sources XP registers for `faultrep.dll`; the ntdll imports
Windows 2000 lacks -- `LdrLockLoaderLock` / `LdrUnlockLoaderLock` (new in ExNtdll, Windows 2000's
own loader lock with XP's contract) and `_vsnwprintf` (now the C runtime's exact contract: an
exact fill, WEOF, the room arithmetic) -- are forwarded by the augmented ntdll; held to XP's ntdll
in the emulator (`test/host/exntdll_loaderlock_hosttest.py`, 2032 checks) and on the target
(`test/faultreptest.c`, comptest check 100); DEFERRED_LOWLEVEL.md, "Windows XP's error reporting
for Office's ink analysis". Open there: `MiniDumpWriteDump` (Windows 2000's dbghelp lacks it).
Upgrade acceptance run #22 (2026-12-09, from the run #21 machine): everything installed, IACOM2.DLL
and the Social Connector load, 9 of 10 applications start -- and `faultreptest` caught a real
defect: a TRY_ONLY `LdrLockLoaderLock` waited while another thread held the loader lock, because
ExCore resolved ntdll routines through GetProcAddress, which takes Windows 2000's loader lock on
every call. `ExCoreGetNtRoutine` now reads ntdll's export directory itself (the base from the
loader list) and never enters the loader (forwarders excepted) -- a fix for every module that
resolves ntdll routines (`test/host/excore_ntroutine_hosttest.py`, 2534 checks). The uninstall
check on the run #22 machine: clean, the XP files, their SharedDLLs counts and the event sources
gone. Run #23 with the fix: `FAULTREP` 8/8, AESPROV 20/20, FILECOPY 15/15, CRYPT32 26/26, OLEI8
6384/6384. The product ID File > Help leaves empty: `test/sppdigitalpid.c` showed SPP answers
the calls (the `DigitalPID2` comes back on the target), so the licence client itself stopped early.
A gdb dump of Word's licence objects showed the licence type read as 2 ("Trial") for a KMS licence,
and a trace of kernel32's locale calls with LCID 0x007F named the cause: Windows 2000 has no
invariant locale, so MSO's `CompareStringW(LOCALE_INVARIANT, ...)` of "KMS" with the type names
failed (error 87). New module ExNls (Windows XP's invariant locale, `modules/exnls/`).
Upgrade acceptance run #24 (2026-12-09, from the run #21 machine, ExNls with 29 functions): the
machine boots with ExNls in csrss, AESPROV 20/20, FILECOPY 15/15, CRYPT32 26/26, FAULTREP 8/8,
OLEI8 6384/6384, `/dstatus` OOB_GRACE 0x4004F00C, 9 of 10 applications start, and **Word's File >
Help shows the activation block and "Product ID: 02260-018-0000106-48511"**. NLSINV: locale
information, validity, formats and calendars all as XP; three findings, fixed after the run: the
character-type tables of Windows 2000 differ from XP's for every locale (the test now compares the
invariant locale with English on the machine under test), Windows 2000's GetStringTypeExW refuses
0x007F (now redirected, alias 1131), and removing `LCMAP_LINGUISTIC_CASING` was wrong -- both
casings recorded for every BMP character on XP and Windows 2000 showed Windows 2000 implements XP's
linguistic casing natively, so the flags now reach it untouched.
Upgrade acceptance run #25 (2026-12-09, with those three fixes): NLSINV 6/6 -- all 2007 of XP's
answers (locale information 971, validity 34, sorting 640, character types 9, formats 119,
calendars 234) -- AESPROV 20/20, FILECOPY 15/15, CRYPT32 26/26, FAULTREP 8/8, OLEI8 6384/6384,
`/dstatus` OOB_GRACE 0x4004F00C, 9 of 10 applications start (PowerPoint: DirectX). The uninstall
check on the run #25 machine: "RESULT: the machine is as Windows had it" -- 19 originals (Internet
Explorer 6 SP1's shlwapi and urlmon among them) byte-identical in system32 and dllcache, ExNls.dll
and everything else of ExWrapper gone.
Error reports had no minidump: Windows 2000's dbghelp.dll has no `MiniDumpWriteDump`, which Office's
crash reporter DW20.EXE and Windows XP's faultrep.dll look up. New module ExDbghelp (Windows XP's
minidump writer and reader, `modules/exdbghelp/`), forwarded from the augmented dbghelp.dll; a lab
probe on a clean Windows 2000 (ExDbghelp loaded directly) wrote the same bytes as XP's own dbghelp
in all 26 cases of `test/minidumptest.c`.
Upgrade acceptance run #26 (2026-12-09, from the run #21 machine): ExDbghelp.dll installed and
dbghelp.dll augmented; MDUMP: the system dbghelp's functions are ExDbghelp's, 26 of 29 checks --
the three others differed only in the x87 last-instruction/operand pointers of the test child's
main thread, which Windows 2000's GetThreadContext changes between calls (XP's own two dumps of
the thread differ there too; the test names and counts those bytes since, and a scratch copy of
the run #26 machine then passes MDUMP 29 of 29); AESPROV 20/20, FILECOPY
15/15, CRYPT32 26/26, FAULTREP 8/8, NLSINV 6/6, OLEI8 6384/6384, `/dstatus` OOB_GRACE 0x4004F00C,
9 of 10 applications start, and **PowerPoint's crash report (DirectX still missing) now says "We
have created an error report that you can send"** -- DW20.EXE wrote its minidump through
ExDbghelp. The uninstall check on the run #26 machine: "RESULT: the machine is as Windows had it"
(dbghelp.dll among the 19 originals restored, ExDbghelp.dll gone).
An import audit of every Office 2010 binary against the installed system found what the
acceptance run's paths do not reach: Outlook's and SharePoint Workspace's password prompt
(credui.dll, which Windows 2000 does not have) and Outlook's `iphlpapi!GetBestInterfaceEx`.
XP SP3's credui.dll joins the xpsys payload; its advapi32 imports Windows 2000 lacks are ExAdvapi's
(`CredpConvertCredential`, `CredpConvertTargetInfo`, with the earlier `CredpEncode/DecodeCredential`),
`GetBestInterfaceEx` is ExWsock's. `test/creduitest.c` on the XP SP3 reference machine: 20 of 20
(its user-principal-name line, recorded there, is a verdict since).
Upgrade acceptance run #27 (2026-12-09, from the run #21 machine): "credui.dll 5.1.2600.5512 ...
Done", IPHLPAPI.DLL and ADVAPI32.DLL augmented; CREDUI 21/21 -- the Credp helpers are ExAdvapi's
and give XP's blocks byte for byte, credui.dll loads from system32 and its "Connect to" dialog
returns what a helper thread typed --, IPHLP 8/8, MDUMP 29/29, AESPROV 20/20, FILECOPY 15/15,
CRYPT32 26/26, FAULTREP 8/8, NLSINV 6/6, OLEI8 6384/6384, `/dstatus` OOB_GRACE 0x4004F00C, 9 of
10 applications start.
Upgrade acceptance run #28 (2026-12-09) added the document round trips through the applications'
automation (OFFDOC, OFFCHECK step 3b): 15 of 17 -- Excel's PDF export needs a printer (as on any
Windows) and Publisher's automation server closed at once. Publisher's root cause (live gdb on a
scratch copy of that machine): its scratch compound files are created with Windows XP's
STGOPTIONS version 2, which Windows 2000's ole32 refuses; ExOle now takes it as XP does
(`modules/exole/exole_storage.c`; DEFERRED_LOWLEVEL.md "Publisher cannot create a publication").
`test/stgoptstest.c` on the XP SP3 reference machine: 25 of 25.
Upgrade acceptance run #29 (2026-12-09, from the run #21 machine): OLE32.DLL augmented with the
two redirects (`GAES3-SYSAUG-COUNT 19`), STGOPT 23/23 (the test's first form; its final 25 checks
pass on a scratch copy of the run #29 machine with the same ExOle), **OFFDOC 20/20** -- Word,
Excel (PDF included, with the test printer), Access, Publisher (create, .pub, PDF, quit) and the
Excel chart --, CREDUI 21/21, IPHLP 8/8, MDUMP 29/29, AESPROV 20/20, FILECOPY 15/15, CRYPT32
26/26, FAULTREP 8/8, NLSINV 6/6, OLEI8 6384/6384, `/dstatus` OOB_GRACE 0x4004F00C, 9 of 10
applications start (PowerPoint: DirectX). A trace of every StgCreateStorageEx / StgOpenStorageEx
call that reached ExOle during the run: Publisher's scratch files and save file (version 2, no
template) and Word's 97-2003 save (version 2, simple mode, the document as the template).
Upgrade acceptance run #30 (2026-12-09, the final ExOle -- simple mode with an encrypted template
in place): STGOPT 25/25, **OFFDOC 23/23** with the reopen checks (Word's .doc, Excel's .xls and the
publication opened again and read back; the trace shows those opens are version-2 StgOpenStorageEx
calls), every other result as in run #29. The uninstall check on the run #29 machine: "RESULT: the
machine is as Windows had it" (19 originals, ole32.dll among them, restored).
Upgrade acceptance run #31 (2026-12-09, run #30's package, with a tracer on Windows 2000's
kernel32!GetProcAddress failure branch, 0x7C590D0A): every result as in run #30; 747 distinct
failed lookups, among them three Windows XP functions Office looks up and Windows 2000 does not
export -- comctl32 `SetWindowSubclass`, shell32 `SHRestricted`, winspool `IsValidDevmodeW`
(DEFERRED_LOWLEVEL.md, "Office 2010 looks XP-era functions up at run time").
Upgrade acceptance run #32 (2026-12-09, comctl32 and shell32 with Windows XP's names --
`GAES3-SYSAUG-COUNT 20`, comctl32 joining the augmented set): XPNAMES 32/32, line for line the
answers Windows XP SP3 gives (32/32 there); every other result as in run #31.
Upgrade acceptance run #33 (2026-12-09, + ExSpool and winspool.drv augmented -- 21 DLLs -- and
ExComctl reduced to forwarders): DEVMODE 27/27 (the same verdicts as on Windows XP SP3), XPNAMES
58/58 (with ExComctl's 26 forwarders landing on comctl32's own code), STGOPT 25/25, OFFDOC 23/23,
CREDUI 21/21, IPHLP 8/8, MDUMP 29/29, AESPROV 20/20, FILECOPY 15/15, CRYPT32 26/26, FAULTREP 8/8,
NLSINV 6/6, OLEI8 6384/6384, `/dstatus` OOB_GRACE 0x4004F00C, 9 of 10 applications start
(PowerPoint: DirectX). The uninstall check on the run #33 machine: "RESULT: the machine is as
Windows had it" -- 21 originals, comctl32.dll and winspool.drv among them, byte for byte in
system32 and dllcache (the check now compares winspool.drv too: `*.DRV` beside `*.DLL`).
Upgrade acceptance run #34 (2026-12-09, run #33's package with the guest batch now counting
winspool.drv -- `GAES3-SYSAUG-COUNT 21`, no file reverted -- and a second run-time trace: failed
LoadLibrary calls, kernel32 0x7C59082D, beside failed GetProcAddress, each with its caller):
every result as in run #33. The failed loads are Office's own probes (resource DLLs of other
languages, its private usp10.dll), the .NET runtime (mscoree.dll -- not part of Windows XP
either), Vista's dwmapi.dll and PowerPoint's d3d9.dll -- and one Windows 2000 gap:
**SharePoint Workspace's shell extension (GROOVEEX.DLL) does not load in Explorer**
(STATUS_DLL_INIT_FAILED): a static initializer stores GetVersionExW and DllMain returns FALSE
below Windows XP SP3 (0x4949BE88 -> 0x494992C3(0, 3)); Office's own processes pass, the version
being raised for their images by ExCompat, but Explorer is not an Office program. ExCompat's
process-wide PEB fields cannot give one module Windows XP's version inside a process that keeps
Windows 2000's; fixed by answering the version per module -- ExVersion, runs #35 and #36 below
(DEFERRED_LOWLEVEL.md, "Office's modules outside Office").
Upgrade acceptance run #35 (2026-12-09, + ExVersion: the augmented kernel32 forwards GetVersion,
GetVersionExA/W and VerifyVersionInfoA/W to it, Windows 2000's own at ordinal-only aliases
1132..1136; the installer's `/preset office2010` writes the module entry `* = 5.1.2600.3
product=14`): Windows starts with that kernel32 (`GAES3-SYSAUG-COUNT 21`, nothing reverted);
**VERSION 25/25** -- MSO.DLL and GROOVEEX.DLL load in a program that is not Office, `MAPILogon`
returns 0 with MSO.DLL loaded (it ended the program with 0xC06D007E before), the test program and
its product-11 module get Windows 2000's own answers byte for byte, its product-14 module Windows
XP SP3's from its DllMain on -- and, with the program given Windows XP SP3, **54/54** (every module
XP SP3's answers); AESPROV 20/20, FILECOPY 15/15, CRYPT32 26/26, FAULTREP 8/8, NLSINV 6/6, OLEI8
6384/6384, IPHLP 8/8, CREDUI 21/21, STGOPT 25/25, XPNAMES 58/58, DEVMODE 27/27, MDUMP 29/29,
`/dstatus` OOB_GRACE 0x4004F00C, 9 of 10 applications start (PowerPoint: DirectX; each time the
smoke test dismisses its crash report, Office's "recover my work and restart" starts it again --
18 PowerPoint faults in the Application log, the same popups as in run #34). OFFDOC 22 of 23: "access-save 0 bytes" was the
test's own race -- it read the database's size from the file's directory entry while Access's
database engine still had the file open (kept open by the script's own Database object from
CurrentDb; Windows writes the size there on a flush or a close, and runs #28 to #34 had read
64 KB or 128 KB of a 280 KB database the same way). The file on the data disk was complete:
286720 bytes, table People with both rows (read back offline). OFFDOC now lets go of that object,
waits for the engine to delete the lock file (`access.laccdb`), judges the file, then opens the
database again and reads the table back (`access-reopen`).
Upgrade acceptance run #36 (2026-12-09, run #35's package with that test): **OFFDOC 24/24**
("access-save 286720 bytes", "access-reopen"), VERSION 25/25 and 54/54 again, every other result
as in run #35 (`GAES3-SYSAUG-COUNT 21`, `/dstatus` OOB_GRACE 0x4004F00C, 9 of 10 applications
start). The guest did not power off within the harness's 3 minutes at the end (qemu stopped
after every result was in; seen before in runs #13, #18, #19, #26, #32 and #33).
The uninstall check on the run #36 machine: "RESULT: the machine is as Windows had it" -- 21
originals byte for byte in system32 and dllcache (kernel32.dll without its version forwarders
among them), ExVersion.dll and the AppCompat entries gone with the rest of ExWrapper, Windows
starting and logging on as before. A guest that does not power off now leaves a screenshot
(`poweroff-blocked-HHMMSS.png`, harness/guest_session.sh) to show what held it.
Upgrade acceptance run #37 (2026-12-09, + ExAds; activeds.dll joins the augmented set --
`GAES3-SYSAUG-COUNT 22`): **ADSSD 27/32** -- #29/#30 by name and ordinal in ExAds.dll and 26 of
the 31 conversions identical to Windows XP SP3's own activeds; the five binary SDs without an owner
or a group failed: Windows 2000's SecurityDescriptor object refuses `put_Owner(NULL)` (E_FAIL) and
`put_Group(NULL)` (E_ADS_BAD_PARAMETER), which XP's takes (a probe of the object on a scratch copy
of that machine; a new object reads back NULL for both). ExAds now leaves a missing owner or
group unset -- XP's result. Upgrade acceptance run #38 (2026-12-09, the final ExAds): **ADSSD
32/32**, every conversion identical to XP SP3's; every other result as in run #36 (AESPROV 20/20,
FILECOPY 15/15, CRYPT32 26/26, FAULTREP 8/8, NLSINV 6/6, OLEI8 6384/6384, IPHLP 8/8, CREDUI
21/21, STGOPT 25/25, XPNAMES 58/58, DEVMODE 27/27, MDUMP 29/29, VERSION 25/25 and 54/54,
`/dstatus` OOB_GRACE 0x4004F00C, 9 of 10 applications start, OFFDOC 24/24). The uninstall check on
the run #38 machine: "RESULT: the machine is as Windows had it" -- 22 originals, activeds.dll
among them.
PowerPoint on Windows XP SP3 without a DirectX redistributable (2026-12-09, the user's question):
Office 2010 installed silently on a scratch copy of the XP SP3 reference machine (onto a 6 GB data
disk: its C: is too small for Office and the local installation source -- the first two tries
ended with MsiInstaller 11601 "Disk full", read from its Application log offline). **All 10
applications start, PowerPoint included**, with nothing but XP's own DirectX 9.0c (4.09.00.0904:
`d3d9.dll` 5.3.2600.5512, `d3d8.dll`, no `d3dx9_*.dll`); PowerPoint's process loads `d3d9.dll`
and `d3d8thk.dll` -- XP's core runtime -- and no D3DX library. PowerPoint 2010 therefore needs the
DirectX 9.0c core runtime only, which Windows 2000 lacks; a redistributable's newer helper
libraries play no part.
PowerPoint on Windows 2000 (2026-12-14): that core runtime -- XP SP3's own `d3d9.dll`, `d3d8.dll`,
`d3d8thk.dll`, from the user's XP media -- now comes with ExWrapper and runs on Windows 2000's own
kernel services (ExGdi's DdEntry1..56; ExVersion answers it the running system's version inside
PowerPoint, which ExCompat gives Windows XP SP3): **all 10 applications start** (runs #44 to #47;
DEFERRED_LOWLEVEL.md "Direct3D 9 on Windows 2000"). How to repeat the Direct3D comparison:
`build/d3d9test.exe` as D3D9TEST.EXE on a FAT data disk with a PROBE.BAT that runs it and echoes a
marker to COM1 -- on the XP SP3 reference machine as it is, on Windows 2000 after installing
ExWrapper (the acceptance run's phase B runs it: `D3D9:` lines). Word's WordArt gallery, which
ended Word the same way (it draws its previews through Direct3D 9; A/B/A on the run #47 machine:
`d3d9.dll` renamed away, Word ends as the gallery opens, kernel32 RaiseException at 0x0002BC3F;
back, it works), is checked through Word's own interface by
`harness/run-wordart-gallery-check.sh <copy of w2krun-acceptance.img> <copy of its data disk>`
(screenshots `wordart-*.png`; on the run #48 machine: the gallery, three styles, a 3-D rotation,
Word closed cleanly); `OFFDOC.VBS` now also makes WordArt and a PowerPoint presentation (upgrade
acceptance run #48: OFFDOC 38/38, every other result as in run #47).
Next, in order: Raw Input for DirectInput 8 (`dinput8.dll` -- XP's, from the same media -- imports
user32's GetRawInputDeviceList and GetRawInputDeviceInfoW, which Windows 2000 lacks; MPC-HC uses
Raw Input too), credui's own
credential saving (four lsass-side Cred* functions -- Windows XP's lsasrv credential manager,
CrediGetSessionTypes / CrediGetTargetInfo / Credi*DomainCredentials, now readable with the XP SP3
symbols), every XP-era program: port from XP and expose the remaining implemented names (kernel32's
DEP policy, DebugBreakProcess, SetUserGeoID, CheckNameLegalDOS8Dot3; advapi32's MD4/MD5/A_SHA,
RegSaveKeyEx, LogonUserEx; msvcrt's _wcserror, _resetstkoflw, _snscanf), iphlpapi's Icmp* (forwarders
to Windows 2000's own icmp.dll, the reverse of XP's icmp.dll forwarding to iphlpapi), the "Upload
Center" popup at Picture Manager start (not seen in runs #25 to #33: Picture Manager opens its main
window).

How to repeat the minidump comparison on Windows 2000: the acceptance run does it in phase B
(`MDUMP:` lines) whenever Windows XP SP3's dbghelp.dll is at `$EXW_XP_DBGHELP` (default
`/tmp/claude-0/xpdbghelp/DBGHELP.DLL`; test lab only -- never committed or shipped), which
`harness/build-exwdata.sh` stages as XPDBGHL.DLL beside MDUMPT.EXE (`build/minidumptest.exe`). For a
focused probe, put both on a FAT data disk with a PROBE.BAT that runs MDUMPT.EXE and echoes a marker
to COM1 (on a Windows 2000 without ExWrapper also `build/ExDbghelp.dll`, which the test then loads
from beside itself) and run `harness/run-guest-batch.sh` on a scratch copy of the image; a case that
differs keeps its three dumps (XP's, ours, XP's again) in `\MDUMPS` on the data disk.

How to repeat the WMI utility comparison on Windows 2000: stage `build/wmiutilstest.exe` as
WMIUTEST.EXE, XP SP3's wmiutils.dll as XPWMIU.DLL (test lab only -- never committed or shipped),
`build/wmiutils.dll` as EXWMIU.DLL and `test/wmiutils_cases.txt` (CRLF) as CASES.TXT on a FAT
data disk with a PROBE.BAT that registers each DLL with `regsvr32 /s` in turn and runs
`WMIUTEST.EXE <dll> CASES.TXT <report> <section>` for sections 1-12 (one process per section),
then `harness/run-guest-batch.sh <scratch copy of a W2K image> <data disk> "<command>" <marker>`;
the XP and EX reports must be identical, and XP's become `test/wmiutils_xp_reference.txt`.

How to repeat the application check after a change: `bash build/build.sh && bash
build/build-excompat.sh && bash build/build-setup.sh && bash build/assemble_package.sh`, then
`harness/build-exwdata.sh --refresh /home/claude/vm/exwdata-ie6.img --output
/home/claude/vm/exwdata-upgrade.img` and `EXW_MASTER_IMAGE=/home/claude/vm/w2kinstall/w2koffice-run21-ie6.img
EXW_DATA_IMAGE=/home/claude/vm/exwdata-upgrade.img harness/run-acceptance.sh --upgrade`
(~10 minutes; results as `OSMOKE:` lines on COM1, screenshots `acceptance-app-*.png`). The
run #5 master (`w2koffice-run5.img`) has no Internet Explorer 6 SP1, which the installer now
requires: it serves only with an Internet Explorer 6 SP1 copy made by
`EXW_SOURCE_MASTER=.../w2koffice-run5.img harness/make-ie6sp1-master.sh <out>`.
Then the uninstall check on the machine that run left:
`harness/run-uninstall-check.sh /home/claude/vm/w2kinstall/w2krun-acceptance.img` (~5 minutes;
ends with "RESULT: the machine is as Windows had it", or the findings). It compares the restored
DLLs with the machine's own originals, `/tmp/claude-0/w2kpristine-ie6sp1` by default (Windows
2000 SP4 + Rollup 1 + Internet Explorer 6 SP1, whose shlwapi.dll and urlmon.dll the installer's
prerequisite brings); `/tmp/claude-0/w2kpristine` is the build's input, without Internet Explorer
6 SP1, and reports those two as different on any machine the current installer accepts.

## 3a. Earlier action — acceptance run (#5) with the pure installer build

Run #4 completed the install (setup exit 0). Run #5 (`vm/run-aesprov5.sh`) repeats the whole path with
the **production installer build only** — `EXADVAES.DLL` is no longer staged on E:, so phase B makes
no diagnostic overlay — and adds: `OSPP.VBS /dstatus` (licensing state through the SPP WMI provider
that InstallOSppMof registers; expected: KMS client, in grace, no KMS host in the VM), the userenv
verbose log (for the 7005 item), and a `ProfileList` export.

Next after the acceptance run: (1) resolve SCM 7005 from the userenv log; (2) Office applications
start (Word/Excel/…) under the installed spoof; (3) WMI autorecover coverage for the MOF rendering;
(4) migrate ExBcrypt's own SHA-2/RSA onto `core/crypto` (dedupe).

---

## 4. KEY FILES, TOOLS, LOCATIONS

**Source** (the git checkout, `/home/claude/w2k-xp-wrappers/`, branch `dev`)
- `core/crypto/` → `excrypto.lib` — shared static crypto (SHA-1/2, AES, Montgomery RSA, PKCS#1, OAEP).
- `modules/exadvapi/exadvapi_aesprov.c` (provider), `exadvapi_cryptoapi.c` (26 entry points +
  osppsvc import redirect), `exadvapi_crypto.h`. Trace build: `EXWRAPPER_DIAGNOSTIC_DEFINES=
  "-DEXADVAPI_CRYPTO_TRACE" ./build.sh` (events + every refused request on COM1, `EXAES[pid]`).
- `modules/excompat/excompat.c` + `exc_mofrender.c/.h` — version spoof resident + mofcomp rendering.
- `modules/exsetupgui/exwrapsetup.c` — the installer (now also retires diagnostic DLLs on upgrade).
- `build/build.sh` (modules), `build-excompat.sh`, `build-gui.sh` (ExSpoof + ExSpoofGui),
  `build-setup.sh` (installer), `assemble_package.sh` (→ `dist/ExWrapperSetup`, production only).
- Tests: `test/host/excrypto_hosttest.py` (2563), `aesprov_hosttest.py` (296, ASan/UBSan + TSan),
  `mofrender_hosttest.py` (2469); on target `build/aesprovtest.exe` (15/15).

**VM harness** (repo `harness/`, run from `/home/claude/vm/`; stock `qemu-system-i386` 8.2.2)
- Clean masters: `vm/w2kinstall/w2kclean-sp4-pristine.img` (SP4) and
  `vm/w2kinstall/w2kclean-ru1.img` (**SP4 + Rollup 1**, the baseline; never booted by a run).
  XP SP3 reference VM: `vm/xpinstall/xpclean-sp3-oobe.img`. How they were built:
  `harness/INSTALL_NOTES.md`.
- `harness/build-exwdata.sh` — ONE FAT32 data disk `vm/exwdata.img` with `\ExWrapperSetup\`
  (the package), `\OFF\` (Office source), the batches (CRLF), `AESTEST.EXE`, MSXML 6 runtime;
  `--trace-exadvapi` stages the diagnostic overlay (never for an acceptance run).
- `harness/run-acceptance.sh` — fresh copy of the RU1 master + data disk, logon, `GINST.BAT`
  from whichever letter the data disk got, follows COM1 to `GAES3-DONE`, powers off. QEMU runs
  in its own session; `--resume` re-attaches the monitor. gdb stub on :1234 (`-s`).
- Batch sources (in git): `diagnostics/GINST.src.bat`, `GOFFAES3.src.bat`, `CLEANUP.BAT`,
  `EVTDUMP.crlf.vbs`, `MSILOG.reg`, `USERENV.crlf.reg`.
- `ntfsread.py IMAGE ls|get|md5 PATH` — offline read of the NTFS C: of a powered-off image
  (e.g. verify system32 / Program Files files, read logs). Uses `dissect.ntfs` (pip).
- Phase B logs on the data disk, offline: `mcopy -s -i vm/exwdata.img@@1048576 ::/LOGS out/`.

---

## 5. RUN PROCEDURE

1. Build: `build/build.sh`, `build-excompat.sh`, `build-gui.sh`, `build-setup.sh`, then
   `assemble_package.sh` (needs `build/msi45_redist/`; the system-DLL recipe `build/sysdlls.recipe`
   is in git -- with `EXW_PRISTINE_DLLS=<originals>` and `build/sysrepl_rollup1/` present it is
   checked against them).
2. `harness/build-exwdata.sh` (VM off).
3. `harness/run-acceptance.sh` in the background (2 h tool limit; the VM survives the monitor,
   `--resume` continues); watch `vm/acceptance-run.log`.
4. After `GAES3-DONE` + power-off: copy `\LOGS` off the data disk; in the ProPlusWW `MSI*.LOG`
   search `Return value 3` and read the custom action just before it; `DSTATUS.TXT` holds
   `OSPP.VBS /dstatus`, `USERENV.TXT` the userenv log for the 7005 item.

---

## 6. COMPLETION CHECKLIST

- [x] 25004 root cause found and fixed (PROV_RSA_AES provider), confirmed on W2K.
- [x] InstallOSppMof root cause found; fix implemented + host-tested; validated on W2K (run #4).
- [x] Installer package production-only, upgrade-clean; tests go through the installer.
- [x] Full install completes (run #4: setup exit 0).
- [x] Acceptance run without diagnostic overlay (run #5); `/dstatus` works (run #7: OOB_GRACE, 30 days).
- [ ] Activation state + Office apps start (10 of 10 start since run #44 -- PowerPoint on Windows XP's Direct3D 9 runtime; `/dstatus`: OOB_GRACE, the KMS client licence awaiting a KMS host).
- [ ] Docs + repo (`Win2000DevCommunity/w2k-xp-wrappers`, branch `dev`) updated.

---

## 7. GOTCHAS (don't re-learn these the hard way)

- **Serial ports are exclusive.** Any process holding COM1 open (the GPA-trace ExRpcrt4, a test
  program) silences every other writer in that process and stalls retrying writers. Trace code opens
  COM1 per line; never combine the GPA-trace ExRpcrt4 with the ExAdvapi trace.
- **Check what the master image really carries.** `w2kclean.img` had the GPA-trace ExRpcrt4 in
  system32 and the old installer had a debug ExRpcrt4 — verify with `ntfsread.py md5` before trusting
  a run, and deploy through the current installer.
- **The chainer log can omit a package's Installer messages** (ProPlusWW): always set the Installer
  logging policy (`MSILOG.REG`, `voicewarmupx`) and read `MSI*.LOG`.
- **A full W2K event log drops new events** (512 KB, keep 7 days): clear before the run
  (`EVTDUMP.VBS /clear`).
- **cmd `%%~nxF` on long names misbehaves on W2K** — iterate a relative wildcard after `pushd`.
- Background QEMU needs `timeout: 7200000`; stage FAT images only with the VM off; C: is NTFS
  (read it offline with `ntfsread.py`; write it only from inside the guest).
- The All Users profile is `All Users.WINNT` here — always `%ALLUSERSPROFILE%`. The SPP store is
  `%ALLUSERSPROFILE%\Microsoft\OfficeSoftwareProtectionPlatform\`.
- OSPP is Warbird-obfuscated: use runtime evidence (traces, GDB, RAM dumps), not static RE.
- **A restart-time move onto a WFP-protected file is refused by smss** (and its source DELETED)
  unless `Session Manager\AllowProtectedRenames` is set for that boot -- replace protected files
  live (stage, then rename aside and rename in), or set the value with the queued move.
- **Windows 2000's RegDeleteKey refuses a key that has subkeys** (no RegDeleteTree before Vista).

---

## 8. GPA RUN RESULT (2026-12-04) — missing-export hypothesis DISPROVEN; parse narrowed

The gpa2 run reached 25004 with a clean trace: **138 resolutions, ZERO misses.** Only:
- OSPP anti-tamper polling: `ZwQueryInformationProcess` (103×), `IsDebuggerPresent` (31×) — all
  resolve fine (non-zero).
- The SPP plugin interface: `SppPluginInitialize` (0x6f023ce9), `SppPluginCreateInstance`
  (0x6f0247ae), `SppPluginShutdown`, `SppPluginCanUnloadNow` — all resolve fine into OSPPOBJS.

So **the empty product-config collection is NOT caused by a missing GetProcAddress export.** The
config load uses statically-imported APIs and/or COM, which the GetProcAddress hook cannot see.

Followed the plugin entry points with `rea`:
- `SppPluginInitialize` → `FUN_6f02063b` (clean): walks a registration linked-list
  (`DAT_6f15e664`); each node holds an **EncodePointer-encoded** init-routine pointer, decoded
  via `DecodePointer` then called. OSPPOBJS imports BOTH `EncodePointer` and `DecodePointer`
  from kernel32 (→ ExKernel), so they share the per-process cookie and the round-trip is sound
  (verified: `RotLeft(RotRight(c^p,c),c)^c == p`, and ExKernel's cookie is set once per process).
  **Not the bug.**
- `SppPluginCreateInstance` → `FUN_6f029ab0`: the SAME obfuscated whitebox transform as
  `FUN_6f08241f` (LCG `*0x343fd+0x269ec3`, VirtualAlloc'd scratch pages, XOR-keyed byte
  permutation). Static RE walled off here.

In-guest at 25004 (pre-rollback):
- SPP registry `HKLM\SOFTWARE\Microsoft\OfficeSoftwareProtectionPlatform` is **EMPTY** (0 keys)
  — it is populated at install completion, so it is not the config source at PIDKEY time.
- Token store is **present**: `tokens.dat` = 2,442,827 bytes (pkeyconfig + the three ltKMS
  product licenses) and `Cache\cache.dat` = 2,272 bytes (the SHA-256 digest index, not the
  product-configs). Both fresh this run.

**Narrowed root cause:** osppsvc has the pkeyconfig on disk (tokens.dat, 2.4 MB) but the
**in-memory parse that turns it into the product-config collection yields nothing on W2K**, and
NOT because of a missing dynamically-resolved export. The failing step is in the obfuscated
engine code, on a statically-imported API or a COM call (XrML is XML → likely MSXML), both
invisible to the GPA trace.

**Next diagnostics (runtime — static RE is walled off by the obfuscation):**
1. Trace osppsvc's COM activations via the ExOle shim (`CoCreateInstance`/`CoGetClassObject`):
   does it create an MSXML DOM to parse the pkeyconfig, and does that fail on W2K? (MSXML6 is
   registered by GOFF4.BAT, but a specific interface/version behavior may differ.)
2. Trace osppsvc's file reads (ExKernel `CreateFileW`/`ReadFile`): does it actually read the
   pkeyconfig blob out of tokens.dat, or bail before it?
3. GDB around `FUN_6f029ab0` / the product-config build, comparing a W2K run to an XP run
   (real-time XP debugging, per the user) to find the exact divergence.

The GPA diagnostic itself is validated and reusable — `build/ExRpcrt4-gpa2.dll`, deployed via
GOFF4.BAT's rename-then-copy. Restore production ExRpcrt4 before shipping.

### 8a. CoCreateInstance (COM) trace result (2026-12-04) — MSXML-over-COM ruled out

Built `build/ExRpcrt4-gpa3.dll`: gpa2 + an in-memory hook on OSPPOBJS's `ole32!CoCreateInstance`
import slot that logs each activation's CLSID and HRESULT (`ExCoCreateInstanceHook` /
`ExGpaLogGuid` in exrpcrt4.c, under `EXRPC_GPA_TRACE`). Ran a full install with it.

Result: reached 25004 with the **same 138-line GPA trace (anti-tamper + SppPlugin init) and
ZERO `GPA CoCreate` lines.** So OSPPOBJS does not call `CoCreateInstance` on the pkeyconfig path
— the parser is **custom code inside the obfuscated engine, not an MSXML DOM over COM.**
(Confirmed OSPPC.DLL imports no COM at all; only OSPPOBJS imports `CoCreateInstance`; OSPPSVC.EXE
imports ole32 but the config-build is in OSPPOBJS. Caveat not yet closed: OSPPOBJS could in
principle use `CoGetClassObject` instead of `CoCreateInstance` — not hooked by gpa3.)

**Where this leaves the root cause.** Two clean diagnostics have each eliminated a class of
cause: it is NOT a missing dynamically-resolved export (GPA), and NOT MSXML-over-COM (CoCreate).
The pkeyconfig → product-config build is a custom, obfuscated routine in OSPPOBJS that yields an
empty collection on W2K. With no missing export and no COM, the most probable remaining cause is
a **statically-imported shim function that returns a subtly different result on W2K than the XP
original** (OSPPOBJS statically imports msvcrt→ExMsvcrt, oleaut32→ExOleaut, ntdll→ExNtdll,
rpcrt4→ExRpcrt4, advapi32→ExAdvapi, kernel32→ExKernel — a wrong string/number/locale/GUID-parse
result there would silently drop every product-config), or a trusted-store read-format issue.
This is consistent with the user's standing emphasis on all-locale correctness.

**Recommended next diagnostics (each ~1 h per run on TCG):**
1. **Store/parse split** — hook ExKernel `CreateFileW`/`ReadFile`/`MapViewOfFile` (osppsvc) to
   confirm whether osppsvc even reads the pkeyconfig blob out of tokens.dat, or bails before it.
   (Store read may be memory-mapped, so include the mapping APIs.)
2. **Return-value trace of OSPPOBJS's static imports** on the config-build — especially the
   locale/number/string/GUID-parse calls (ExMsvcrt `wcstol`/`sscanf`/`_wcsicmp`, ExOleaut
   `VarBstr*`, rpcrt4 `UuidFromStringW`, ole32 `CLSIDFromString`) — to find the one that returns
   a W2K-wrong value. This is the likeliest path to the actual fix.
3. **Also extend the CoCreate hook to `CoGetClassObject` + OSPPSVC.EXE** to fully close the
   COM caveat before abandoning the MSXML angle.
4. **W2K-vs-XP GDB comparison** of the config-build if a reference XP+Office image is available.

The diagnostic ExRpcrt4 builds (gpa/gpa2/gpa3) are reusable; restore production ExRpcrt4 before
shipping. The reproduction is 100% reliable and the harness (rename-then-copy swap via GOFF4.BAT,
2 h run window, serial trace) is solid, so each new diagnostic is a one-line build change + a run.
