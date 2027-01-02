#!/bin/bash
#============================================================================
# build-exwdata.sh -- build the FAT32 "data disk" an installer-based test run
# boots with, from the current ExWrapper package and the Office media.
#
# The test runs (GINST.BAT -> restart -> GOFFAES3.BAT) look for everything they
# need by scanning drive letters, so ONE data disk carries all of it:
#
#   \ExWrapperSetup\   the installer package exactly as build/assemble_package.sh
#                      lays it out (ExWrapperSetup.exe + modules\ drivers\ wbem\ sysaug\
#                      tools\ msi45\ winsxs\ xpsys\); GINST.BAT runs it /silent /reboot
#   \OFF\              the Office 2010 ProPlus source (setup.exe at its root)
#   GINST.BAT          phase A: arm phase B, run the installer, restart
#   GOFFAES3.BAT       phase B: verify the install, clean state, self-test,
#                      silent Office install through the installed spoof tools,
#                      collect logs into \LOGS, then OFFCHECK.BAT
#   OFFCHECK.BAT       checks the installed Office: WMI provider + licensing
#                      (OSPP.VBS /dstatus), every application's start-up
#                      (OFFSMOKE.EXE), WMI / Dr. Watson / event logs
#   OFFSMOKE.EXE       on-target start-up test of the Office applications
#   CLEANUP.BAT        removes Office/SPP state of earlier attempts
#   EVTDUMP.VBS        exports/clears an event log through WMI
#   OFFDOC.VBS         document round trips through the Office applications'
#                      automation (OFFCHECK.BAT step 3b): Word, Excel,
#                      PowerPoint, Access, Publisher create, save (2010,
#                      97-2003, PDF) and reopen; an Excel chart and Word WordArt
#   AESTEST.EXE        on-target known-answer test of the PROV_RSA_AES provider
#   FILECOPY.EXE       on-target test of Windows XP's CopyFileEx flags (kernel32)
#   CRYPT32T.EXE       on-target test of Windows XP's crypt32 behaviour (ExCrypt)
#   FAULTRPT.EXE       on-target test of what Windows XP's error reporting needs:
#                      ntdll's loader-lock functions and _vsnwprintf (ExNtdll),
#                      faultrep.dll from the xpsys payload, its event sources
#   NLSINVT.EXE        on-target test of Windows XP's invariant locale (ExNls):
#                      every locale function asked about LOCALE_INVARIANT must
#                      answer as Windows XP SP3 does (test/nlsinvariant_xp.h)
#   OLEI8.EXE          on-target comparison of 64-bit integer OLE Automation
#                      (VT_I8/VT_UI8, SetOaNoCache) between Windows XP's oleaut32
#   XPOLEAUT.DLL       and ExWrapper's; XPOLEAUT.DLL is Windows XP SP3's own
#                      oleaut32.dll (test lab only: staged from $EXW_XP_OLEAUT32
#                      when that file exists, never part of the package)
#   IPHLPT.EXE         on-target test of Windows XP's GetBestInterfaceEx and ICMP
#                      echo functions through iphlpapi (ExWsock): GetBestInterface's
#                      answers, no IPv6; pings of 127.0.0.1 (synchronous, event,
#                      APC), the parsers, Icmp6CreateFile, do_echo_req/rep
#   CREDUIT.EXE        on-target test of Windows XP's credui.dll (from the xpsys
#                      payload) and the Credential Manager helpers it imports
#                      from advapi32 (ExAdvapi): Windows XP's block layouts,
#                      encryption round trips, user-name parsing and a prompt
#                      a helper thread fills in
#   STGOPTT.EXE        on-target test of Windows XP's STGOPTIONS version 2 in
#                      StgCreateStorageEx / StgOpenStorageEx (ole32 -> ExOle):
#                      Publisher's scratch-file call, XP's refusals, template
#                      files (EFS)
#   XPNAMEST.EXE       on-target test of Windows XP's names for the functions
#                      Windows 2000's comctl32/shell32/shlwapi export by ordinal
#                      only (SetWindowSubclass, DPA/DSA, MRU lists, SHRestricted,
#                      the ILxxx functions, IsUserAnAdmin, the shared memory):
#                      each name at its ordinal's address, the functions at work
#   UXTHEMET.EXE       on-target test of uxtheme.dll (ExUxTheme) in the classic
#                      state: XP's export table, OpenThemeData / #61, the window
#                      properties, DrawThemeParentBackground's messages, the
#                      handle functions' checks, the system values with no
#                      theme, EnableTheming, GetThemeDocumentationProperty
#   UXTTHEME.MSS       the theme file UXTHEMET.EXE reads documentation from
#                      (test/uxthemetest_theme.rc; holds no visual style)
#   CONNEXT.EXE        on-target test of Windows XP's Winsock extension
#                      functions ConnectEx / DisconnectEx and
#                      SO_UPDATE_CONNECT_CONTEXT (ExWsock in the augmented
#                      msafd.dll): events, completion ports, data after the
#                      connection, refusals, the context update, DisconnectEx
#   TCPTABT.EXE        on-target test of Windows XP's TCP/UDP owner tables in
#                      iphlpapi (ExWsock): GetExtendedTcpTable /
#                      GetExtendedUdpTable in every class, the owning process
#                      of this program's, a child's and the System process's
#                      endpoints, GetOwnerModuleFrom*Entry, AllocateAndGet*,
#                      the statistics functions with a family
#   ADAPTADR.EXE       on-target test of Windows XP's GetAdaptersAddresses in
#                      iphlpapi (ExWsock): the errors and size contract,
#                      Windows XP's packing, every adapter -- the loopback
#                      interface included -- with its addresses, multicast
#                      groups, DNS data and friendly name, the GAA_FLAG_*
#                      switches, all derived from the machine's own data
#   ADDRINFT.EXE       on-target test of Windows XP's getaddrinfo, getnameinfo
#                      and their wide forms in ws2_32 (ExWsock): the argument
#                      checks and errors, numeric hosts in every form, the
#                      services database, AI_CANONNAME, IPv6 literals, name
#                      and address lookups through the name space providers
#   XPLOOKT.EXE        on-target test of the Windows XP functions Steam and its
#                      web helper look up at run time: NtOpenProcessTokenEx /
#                      NtOpenThreadTokenEx, ntdll's IP text routines, the DEP
#                      policy functions, hid.dll's report functions,
#                      GetPerformanceInfo, CancelIPChangeNotify
#   WMIFLAGT.EXE       on-target test of WMI's locator (ExWbem) and Windows XP's
#                      connection flags: ROOT\CIMV2 with and without
#                      WBEM_FLAG_CONNECT_USE_MAX_WAIT, Steam's BIOS read, the
#                      other flags against the system's own wbemprox.dll
#   JOBCLOSE.EXE       on-target test of Windows XP's
#                      JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE (ExKernel and the
#                      ExSvcHost service): set, query and refusals as XP, the
#                      job's processes ended when its last handle is closed
#   CERTSHA2.EXE       on-target test of Windows XP SP3's SHA-2 certificate
#                      signatures in crypt32 (the OID entries the installer
#                      registers, ExAdvapi's PROV_RSA_AES): the OID table,
#                      signatures, hashes, a chain and the SSL policy
#   NLATEST.EXE        on-target test of Windows XP's Network Location
#                      Awareness name space through Winsock 2 (ExWsock's
#                      provider, WSANSPIoctl, the ExSvcHost service): lookups,
#                      notifications and friendly names as XP answers them
#   DROPSHAD.EXE       on-target test of Windows XP's class style CS_DROPSHADOW
#                      and its drop shadow (user32 -> ExUser): registration,
#                      the class bit read back, the shadow window's shape,
#                      pixels, position, Z order and life with its owner
#   ALPHAICO.EXE       on-target test of Windows XP's 32-bpp alpha icons and
#                      cursors (user32's CreateIconIndirect -> ExUser): Adobe
#                      Photoshop CS4's tool cursors, drawn and read back
#   SHATTR.EXE         on-target test of Windows XP's SFGAO_STREAM (shell32's
#                      SHGetDesktopFolder / SHBindToParent -> ExShell): a
#                      folder of the file system is not a stream (Bridge CS4)
#   CC6TEST.EXE        on-target test of Windows XP's Common Controls 6.0 for a
#   CC5TEST.EXE        program whose manifest asks for it (ExKernel's
#                      Side-by-Side, the store's assembly): CC6TEST carries the
#                      manifest and gets 6.0, CC5TEST does not and keeps the
#                      system's comctl32.dll (ExtendScript Toolkit CS4)
#   VCLSTEST.EXE       on-target test of Windows XP's versioned window classes
#   VCLSMIX.EXE        (ExUser behind the augmented user32.dll): VCLSTEST's
#                      manifest names Common Controls 6.0 -- its classes under
#                      their version-specific names, the plain names read back,
#                      FindWindow, dialogs; VCLSMIX starts with Windows' own
#                      comctl32.dll and loads 6.0 under a context of its own,
#                      both versions' controls alive together (Windows
#                      Explorer with Internet Explorer 6's browseui.dll)
#   VCLSDLL.DLL        VCLSMIX's DLL with a resource-2 manifest: the module
#                      context Windows XP's loader keeps for it (QueryActCtxW's
#                      IS_HMODULE / IS_ADDRESS forms, as Office 2010's mso.dll
#                      asks for its own)
#   VCLSLAZY.EXE       a Common Controls 6.0 class used under a context before
#                      6.0 is loaded (EXCEL.EXE's combo boxes at an automation
#                      start): the class's DLL loaded at that first use
#   PENDTEST.EXE, .DLL on-target test: a process ends although one of its
#                      threads held a lock of ExWrapper's (ExCore)
#   IMGLTEST.EXE       on-target test of image lists for both libraries of
#                      common controls in one program (ExComctl): lists of
#                      Windows' own comctl32.dll in 6.0's functions and controls
#   INFREGT.EXE, .DLL  on-target test of the modules an INF section registers
#                      and unregisters, as Windows XP does it (ExSetup): one
#                      that fails does not end the section, a callback is told
#   DRVPOLCY.EXE       on-target test of packages signed for the Windows a
#                      setup program was given (ExTrust): accepted there, and
#                      afterwards by Windows File Protection
#   SHITEMST.EXE       on-target test of shell32's functions 747, 748 and 750
#                      (ExShell): the attributes of the items in a data object,
#                      edit controls that take only what may be in a name
#   DELGFLD.EXE, .DLL  on-target test of shell extensions whose items stand
#                      among those of My Computer, the desktop, My Network
#                      Places and the Control Panel (ExShell)
#   KDLLTEST.EXE       on-target test of Windows XP's rule that a process's
#                      activation contexts come before the Known DLLs
#                      (ExNtos.sys's NtOpenSection rule, the device request
#                      a creator names its new process's Known DLLs with)
#   WMFTEST.EXE        on-target test of the Windows Media Format runtime the
#                      installer sets up from the XP media (a clip written
#                      with the Format SDK's writer and read back with its
#                      reader: the codecs found through their registration,
#                      Windows XP's DRM client in place of Windows 2000's)
#   INKTEST.EXE        on-target test of InkBall and the Tablet PC ink platform
#                      the installer sets up from the Tablet PC Edition 2005
#                      media (inkball.exe and its shortcut; an InkCollector on
#                      a window, the pen input server wisptis.exe started
#                      through COM, a stroke drawn with the mouse comes back
#                      as ink)
#   XPPROGT.EXE        on-target test of MSConfig and the games of Windows XP
#                      the installer sets up from the XP media (every file, the
#                      names Start -> Run knows, the shortcuts, the registered
#                      client of the Internet games; then each program started,
#                      its window looked at and closed)
#   MANYAPPS.EXE       on-target stress test: every program of the Start menu at
#                      the same time, some closed, others and the same ones
#                      started, round after round; no program may fail or hang,
#                      and the kernel's memory and the handles come back
#   COMPOSIT.EXE       on-target test of Windows XP's WS_EX_COMPOSITED
#                      (user32 -> ExUser): creation rules, the style read back,
#                      SetWindowLong and SetParent as XP handles them
#   SUSPPROC.EXE       on-target test of Windows XP's NtSuspendProcess /
#                      NtResumeProcess (ntdll -> ExNtdll): suspension of every
#                      thread, nesting, the access and handle checks, an ending
#                      process
#   FASTCALL.EXE       on-target test of Windows XP's fast system calls
#                      (ExNtos.sys's SYSENTER entry, the augmented ntdll's
#                      KiFastSystemCall block): the exports and SharedUserData's
#                      SystemCall / SystemCallReturn, services entered with XP's
#                      stub through each entry, threads at once, a debugger
#                      stepping through SYSENTER -- Windows XP's answers
#   PROCFEAT.EXE       on-target test of the processor features Windows XP's
#                      kernel reports (IsProcessorFeaturePresent; SSE2 from the
#                      ExNtos.sys kernel driver): every entry against XP's rule
#                      from CPUID, SSE2 code running and its XMM state kept
#                      across thread switches
#   WAITALLT.EXE       on-target test of what a satisfied wait for ALL of
#                      several objects answers (ntdll's NtWaitForMultipleObjects
#                      routine): WAIT_OBJECT_0 / WAIT_ABANDONED_0 as on XP for
#                      kernel32, user32's MsgWait and the native call; every
#                      other answer unchanged
#   EXTPROC.EXE        on-target test of Windows XP's process information
#                      answers (NtQuerySystemInformation: ntdll's routine ->
#                      ExNtos.sys): class 57's layout, each thread's kernel
#                      stack and Win32 start address, the page directory
#                      frames, the length and probe rules; class 5 given a
#                      buffer too small reporting the size it needs
#   HANDLEX.EXE        on-target test of Windows XP's SystemExtendedHandle-
#                      Information (class 64: ntdll's routine -> ExNtos.sys):
#                      the layout and length rules, this process's handles
#                      against class 16, the probe rules
#   PNAMES.EXE         on-target test of Windows XP's process image names
#                      (classes 5 and 57: ntdll's routine -> ExNtos.sys):
#                      copies of itself named past 15 characters, in other
#                      scripts, with characters whose low byte is 0, started
#                      under another case; the name layout; Toolhelp32
#   PIMAGE.EXE         on-target test of Windows XP's ProcessImageFileName
#                      (NtQueryInformationProcess class 27: ntdll's routine
#                      -> ExNtos.sys) and psapi's GetProcessImageFileNameW/A
#                      built on it: the whole "\Device\..." name, the size
#                      and access rules, Windows XP's buffer-too-small answers
#   STACKBT.EXE        on-target test of Windows XP's stack traces: kernel32's
#                      and ntdll's RtlCaptureStackBackTrace and ntdll's
#                      RtlWalkFrameChain (-> ExNtdll), each check in a child
#                      process: a known chain, a NULL hash, the 64-frame
#                      limit, the walk's stops at a broken chain, a return
#                      address on the stack and one outside every module
#   SIDSTR.EXE         on-target test of Windows XP's SID strings:
#                      ConvertStringSidToSidW / A (-> ExAdvapi) with the
#                      SDDL two-letter SID strings, the numeric form, the
#                      last-error and memory contract, four threads at once
#   IMGBASE.EXE        on-target test: every DLL a program loads at the
#                      address it is linked for -- the augmented system DLLs
#                      (the installer moves one whose grown image reaches a
#                      neighbour) and ExWrapper's modules (the 0x5C000000
#                      block) -- as on Windows XP
#   NOIMPORT.EXE       on-target test: an image that imports nothing (no
#                      import directory, as a packer stub) starts with
#                      kernel32 loaded and initialised, as on Windows XP
#   FIBERS.EXE         on-target test of Windows XP's fiber conversion
#                      (ConvertFiberToThread, HasFiberData, DeleteFiber;
#                      ExKernel) and IsGUIThread (ExUser) -- AnyDesk's
#   ATTACHC.EXE        on-target test of Windows XP's AttachConsole: a copy
#                      of itself without a console joins the batch's console
#                      (ExKernel, ExConsrv in csrss), writes there, takes a
#                      Ctrl+Break, frees it and attaches again
#   LAYERINH.EXE       on-target test of Windows XP's layer inheritance
#   LAYERCON.EXE       (__COMPAT_LAYER; include/exlayers.h, ExCompat): started
#                      by ExSpoof with Windows XP SP3, the programs it starts
#                      inherit the WINXPSP3 layer by Windows XP's rules --
#                      LAYERCON, without user32, through ExCompat's
#                      CreateProcessW hook
#   WTSSESS.EXE        on-target test of the machine's sessions through
#                      wtsapi32 (WTSEnumerateSessions, WTSQuerySessionInfor-
#                      mation -> ExAdvapi without a terminal server): the
#                      console session with Windows XP's answers -- AnyDesk's
#                      service lists them
#   SVCSESS.EXE        on-target test of Windows XP's session-change
#                      notifications: a service accepting SESSIONCHANGE
#                      (ExAdvapi) and a registered window (ExUser) get the
#                      lock and unlock ExWinlogon records -- AnyDesk's service
#   PWRBTN.EXE         on-target test: the power button asks the programs
#                      (WM_QUERYENDSESSION) before Windows shuts down, as on
#                      Windows XP (ExWinlogon); the harness presses the button
#   RAWINPT.EXE       on-target test of Windows XP's raw input in user32
#                      (ExUser): devices, registrations, keyboard and mouse
#                      input through SendInput, GetRawInputData/Buffer, the
#                      life of an HRAWINPUT, RIDEV_NOLEGACY
#   RAWPTR.EXE         on-target test of the mice's own records for raw input
#                      (ExNtos.sys, exntos_pointer.c): every mouse watched and
#                      named, wrong requests, any position, many listeners,
#                      registrations and threads at once
#   IDESRCHT.EXE       on-target test of Windows XP's quick search for IDE
#                      drives (ExNtos.sys, exntos_idesearch.c): every channel
#                      searched and timed, also while the disks work
#   SVCJOIN.EXE        on-target test of the service controller that serves
#                      programs while Windows starts (ExAdvapi's part of
#                      services.exe, exadvapi_servicestart.c): GINST.BAT creates
#                      its services before the restart, one keeps the automatic
#                      start from ending while another asks for the rest
#   D3D9TEST.EXE       on-target test of Direct3D 9 / 8 (Windows XP's d3d9.dll,
#                      d3d8.dll, d3d8thk.dll) and their kernel road, gdi32's
#                      DdEntry1..56 (ExGdi): the display's DirectDraw object
#                      made, queried and deleted through the kernel, the
#                      adapter, its mode and HAL against the machine's own view
#   XPEXPT.EXE         on-target test of the Windows XP functions msvcrt.dll,
#                      kernel32.dll, ntdll.dll and user32.dll export for every
#                      program (__iob_func & the locale accessors, _strtoi64,
#                      _aligned_*, _scprintf & co., GetSystemTimes,
#                      GetProcessHandleCount, CheckRemoteDebuggerPresent, bsearch,
#                      RtlGetNtVersionNumbers, DisableProcessWindowsGhosting):
#                      imported by name, XP's answers
#   XPK32T.EXE         on-target test of the Windows XP kernel32 functions
#                      ExKernel implemented before kernel32 exported them, now
#                      exported as Windows XP SP3's code (8.3 names, the last
#                      error and pointer encoding, the code page file name,
#                      the registry quota, firmware variables, NUMA with the
#                      kernel's classes 55 / 60, the geographical locations,
#                      the LZ family, DebugBreakProcess and ntdll's remote
#                      break-in with a debugged child): the same 161 answers
#                      as Windows XP SP3
#   XPEXP2T.EXE        on-target test of the second round of Windows XP
#                      functions published from the modules: advapi32's MD4 /
#                      MD5 / SHA-1 primitives (every context byte),
#                      RegSaveKeyExW / A in every format and refusal,
#                      IsTokenUntrusted, the CodeAuthz names of the Safer
#                      level functions; shell32's SHTestTokenMembership;
#                      gdi32's GdiGetBitmapBitsSize -- Windows XP SP3's answers
#   XPLOCNT.EXE        on-target test of Windows XP's SHSetLocalizedName
#                      (shell32, from ExShell): desktop.ini [LocalizedFileNames]
#                      and [.ShellClassInfo], the hidden system desktop.ini and
#                      system folder, the refusals and the rename fallback --
#                      Windows XP SP3's answers
#   VISTAEHT.EXE       on-target test of Windows Vista's exception handling in
#                      msvcrt (from ExMsvcrt): C++ code built for Vista (/EHs and
#                      /EHa, __CxxFrameHandler3) -- catch by value / reference /
#                      base / pointer, virtual bases, rethrow, unwinding,
#                      uncaught_exception, the runtime's own bad_cast, the
#                      structured-exception translator, exception specifications
#                      and std::bad_exception (__CxxFrameHandler2) -- Visual C++
#                      2005's EH4 frames (_except_handler4_common: filters,
#                      __finally, local and global unwinds, the cookie checks),
#                      and the Vista names the augmented msvcrt publishes
#   XPMSV3T.EXE        on-target test of the third round: msvcrt's _snscanf /
#                      _snwscanf / _cwscanf (Windows XP's scanf engine), the
#                      wide console functions and the __crt* NLS wrappers
#   XPNTD3T.EXE        on-target test of the third round: ntdll's lock-free
#                      SList names and the debug-print filter / DbgPrintEx
#   TRACEGT.EXE        on-target test of Windows XP's EnumerateTraceGuids over
#                      Windows 2000's WMI service (two providers, a session)
#   XPSETUPT.EXE       on-target test of setupapi's Windows XP names: the
#                      renamed functions (Windows 2000's own) and ExSetup's
#                      catalog, global-flag, policy-channel and admin code
#   CATRMT.EXE         on-target test of Windows XP's CryptCATAdminRemoveCatalog
#                      and CryptCATAdminResolveCatalogPath (wintrust -> ExTrust):
#                      a genuine catalog added to the driver catalogs under a
#                      test name, resolved, removed, and XP's edge answers
#   RPCUNRT.EXE        on-target test of Windows XP's RpcServerUnregisterIfEx
#                      (rpcrt4 -> ExRpcrt4): an RPC server and its own client on
#                      ncalrpc and loopback TCP, an interface's strict context
#                      handles destroyed and the others kept
#   RPCCALLR.EXE       on-target test of Windows XP's RpcServerInqCallAttributesW
#                      and A (rpcrt4 -> ExRpcrt4): an RPC server asks who calls
#                      it, as the user-mode driver framework's manager does
#   LOGONEXT.EXE       on-target test of Windows XP's LogonUserExW / LogonUserExA
#                      (advapi32 -> ExAdvapi), run as LocalSystem by a temporary
#                      service of its own: logons of a temporary account with
#                      the profile, the logon SID and the quota limits
#   KRNLVER.EXE        on-target test of ExCompat's kernel image version
#                      presentation: run plain (the kernel image's block is the
#                      file's own), then given Windows XP SP3 through
#                      ExCompatCfg and through ExSpoof (5.1.2600.5512 by every
#                      name of the file; copies and other files untouched)
#   MSIUI.EXE          on-target test of Windows Installer's external user
#   MSIUI1.MSI         interface: the service's messages reach a record and a
#   MSIUI2.MSI         string handler, and the restart question is answered
#   MSIUI3.MSI         "No" (3010, no restart); and its EXE custom actions run
#                      (immediate, deferred, LocalSystem: each started with a
#                      token from SaferComputeTokenFromLevel); its three
#                      packages beside it
#   PKGVER.EXE         on-target test of Windows Installer following the program:
#   PKG*.MSI           a package is told the Windows its program sees (ExMsi),
#                      installed, repaired, changed, upgraded and removed; its
#                      packages beside it (test/packageversion/build_packages.py)
#   NEWERNT.EXE        on-target test of "Run as newer NT" (ExSpoof /newer,
#   NEWERNTC.EXE       ExSpoofGui /newer): programs get the oldest Windows that is
#                      enough for them, one that refuses is offered a newer one;
#                      the entries of Windows Explorer's menu; NEWERNTC is a
#                      program without user32, whose version comes from its parent
#   PRNDRV.EXE         on-target test of Windows XP SP2's AddPrinterDriverEx flag
#                      APD_COPY_FROM_DIRECTORY (winspool -> ExSpool): an
#                      installed driver's files installed from their own folder
#   SSE2MATH.EXE       on-target test of Windows XP's SSE2 math routines in
#                      msvcrt (-> ExMsvcrt): _set_SSE2_enable, then ceil, floor,
#                      modf, atan, exp, log, log10, pow and _CIpow / _CIexp bit
#                      for bit Windows XP's, errno and _matherr in the special
#                      cases (on a processor with SSE2: EXW_CPU)
#   ACCTNAME.EXE       on-target test of Windows XP's service accounts by name
#                      and by SID (advapi32 -> ExAdvapi): LookupAccountName /
#                      Sid, LsaLookupNames / Sids, and the RPC runtime's
#                      mutual-authentication lookup of "LocalService"
#   SVCACCT.EXE        on-target test of services that run as LocalService and
#                      NetworkService (advapi32 -> ExAdvapi): CreateService,
#                      ChangeServiceConfig with the account they have, as a
#                      product's repair does it, QueryServiceConfig, StartService
#   SAFERTOK.EXE       on-target test of Windows XP's Safer token computation
#                      (advapi32 -> ExAdvapi: SaferComputeTokenFromLevel at the
#                      five levels, the inert token Windows Installer 4.5 asks
#                      for, a program started with it) and NtCompareTokens
#                      (ntdll -> ExNtdll)
#   SVCPROFT.EXE       on-target test of the service accounts' profiles as
#                      Windows XP's userenv makes them (advapi32 -> ExAdvapi:
#                      the folder and hive security, the classes hive and its
#                      link, and from a service of each account its Local
#                      AppData, a file and keys written in its own profile;
#                      each service started by its first StartService)
#   KAVUTEST.EXE       on-target test of Kaspersky Anti-Virus 2019's user-mode
#                      needs from Windows XP (psapi's EnumPageFiles, crypt32's
#                      CryptSIPRetrieveSubjectGuidForCatalogFile, rpcrt4's
#                      RpcServerInqCallAttributesA, setupapi's
#                      SetupVerifyInfFile, SetupUninstallOEMInf and
#                      SetupInstallFromInfSection with Windows XP's flags,
#                      ntdll's keyed events)
#   SYSPARAM.EXE       on-target test of Windows XP's six per-user DWORD system
#                      parameters (user32 -> ExUser: the ClearType settings,
#                      the focus border, ClickLockTime) and IsWindowInDestroy
#   TSFTEST.EXE        on-target test of Windows XP's Text Services Framework
#                      (msctf.dll from the XP media) and ntdll's
#                      RtlUnhandledExceptionFilter (-> ExNtdll)
#   XPKTEST.EXE        on-target test of Windows XP's kernel exports, which
#   XPKTEST.SYS        ExNtos.sys publishes (push locks, in-stack queued spin
#                      locks, KeFlushQueuedDpcs, the WMI consumer routines over
#                      ExSvcHost's WMI bridge, ...): the driver imports XP's
#                      names, so it loads only when the kernel exports them
#   XPKTST2.SYS        XPKTEST.EXE's second driver: the names BlackWingCat's
#                      extended kernel adds (partition routines, deferred
#                      StartIo, job objects, tokens, NDIS, video port, SCSI
#                      port ...), as ExNtos.sys gives them with XP's code
#   XPKTST3.SYS        and its third: Windows XP's routines for partition
#                      tables and for the stacks of devices
#   XPWMIT.EXE         on-target test of Windows XP's contract for a WMI
#   XPWMIP.SYS         provider that registers a callback, which ExNtos.sys
#                      keeps for the drivers built for Windows XP: the driver
#                      (subsystem 5.01) registers a WPP-style provider block
#                      and deregisters it while a call is in its routine
#   XPTRACE.EXE        on-target test of Windows XP's event tracing and WMI
#   XPTRACE.SYS        functions, for programs and for drivers: messages and
#                      events written, read back, merged, read while they come,
#                      eight threads at once, the kernel's routines
#   XPCODES.EXE        on-target test of Windows XP's device control codes for
#                      disks, volumes, CD-ROM drives, the mount manager and
#                      IDE channels, which ExNtos.sys answers for Windows
#                      2000's drivers; and of all of them at once
#   XPWMIC.EXE         on-target test of Windows XP's WMI classes: what each
#                      says, its methods and events, ordinary users, the
#                      event consumers, the formatted performance classes; and
#                      all of it from many threads at once
#   XPWMIS.VBS         the same for Windows XP's scripting objects
#   XPWMICMD.VBS       the same for Windows XP's command wmic: every output
#                      format, every alias, a pipe, wrong input
#   XPPNPT.EXE         on-target test of Windows XP's rule for a Plug and Play
#   XPPNPP.SYS         driver started before any device uses it, which
#   XPPNP0.SYS         ExNtos.sys gives the drivers built for Windows XP: the
#                      driver (built for XP, and for 2000 as XPPNP0.SYS) sets
#                      AddDevice and makes a control device; no device node
#                      names it
#   XPDRVST.EXE        on-target test of the settings ExNtos.sys writes for a
#   XPDRVSP.SYS        vendor's driver built for Windows XP before its
#                      DriverEntry runs (Kaspersky's klif: its own Windows 2000
#                      switches): the probe driver, named in ExNtos.sys's
#                      table by its version resource, reads its switches in
#                      DriverEntry
#   XPHIDT.EXE         on-target test of Windows XP's HidNotifyPresence,
#   XPHIDP.SYS         DllInitialize and DllUnload of hidclass.sys
#                      (ExNtos.sys): the driver, built for Windows XP, is the
#                      minidriver of a virtual HID device that comes and goes
#   DEVREST.EXE        on-target test of Windows XP's restart of a device whose
#   DEVREST.SYS        driver has reported a failure (ExNtos.sys): the driver of
#                      a device that fails on request
#   DRVMODEL.EXE       on-target test of the models section an INF has for
#                      Windows XP, and of SetupDiGetActualSectionToInstallEx
#                      (ExSetup): INFs of its own, text and compiled
#   MSDESC.EXE         on-target test of Microsoft's USB descriptors, by which a
#   MSDESC.INF         device says itself which driver it is for (ExNtos.sys);
#   MSDESCN.INF        its devices are a program outside the machine
#                      (harness/usb_test_devices.py)
#   SDDLTXT.EXE        on-target test of Windows XP's security descriptors as
#                      text, both ways (ExAdvapi)
#   SVCHTEST.EXE       on-target test of Windows XP's service host (ExAdvapi in
#   SVCHTST1.DLL       svchost.exe): a group of services of its own, one made
#   SVCHTST2.DLL       for Windows XP's host, one as Windows 2000 has them
#   USERNAME.EXE       on-target test of GetUserName, GetUserNameEx and SSPI in a
#                      thread that acts for a client at every level (ExAdvapi)
#   MODREF.EXE         on-target test of references to DLLs (GetModuleHandleEx,
#                      LdrAddRefDll; ExKernel, ExNtdll), and of DLLs that come
#                      and go while other threads use the loader
#   HIVEUNL.EXE        on-target test of NtUnloadKeyEx (ExNtdll, ExNtos.sys):
#                      a registry hive that is still in use
#   SHORTNAM.EXE       on-target test of SetFileShortName (ExKernel, ExNtos.sys)
#   XPBASEFN.EXE       on-target test of Windows XP's smaller ntdll and
#   CALLOUT.DLL        kernel32 functions (ExNtdll, ExKernel), and its DLL
#   IDLETASK.EXE       on-target test of Windows XP's idle tasks (ExAdvapi,
#                      ExSvcHost)
#   XPCRED.EXE         on-target test of Windows XP's stored credentials: names,
#                      session credentials, load (ExAdvapi)
#   SAFERPOL.EXE       on-target test of Windows XP's software restriction
#                      policies (ExAdvapi)
#   DNSCONF.EXE        on-target test of DnsQueryConfigAllocEx and the DNS
#                      client's configuration (ExDnsapi)
#   AUTOPLAY.EXE       on-target test of programs that refuse AutoPlay
#                      (ExShell, Explorer)
#   CONSNOTE.EXE       on-target test of winsta's console notifications and of
#                      its Remote Assistance functions (ExUser, ExAdvapi)
#   XPDVT.EXE          on-target test of Windows XP's DualView
#   XPDVP.SYS          (VideoPortCreateSecondaryDisplay, ExNtos.sys): miniport
#   XPDVD.DLL          and display driver of QEMU's bochs-display, one adapter
#                      with two independent displays; runs where the machine
#                      has that adapter (run-acceptance.sh, EXW_DUALVIEW=1)
#   HTTPAPIT.EXE       on-target test of Windows XP's HTTP Server API
#                      (httpapi.dll and http.sys from the XP media): a URL
#                      reservation round trip and one loopback request
#   ADSSDT.EXE         on-target test of Windows XP's activeds #29 / #30
#                      (activeds.dll -> ExAds): security descriptors between
#                      their binary form and ADSI's objects, each result's
#                      hash compared with Windows XP SP3's (dump: LOGS\ADSSD.TXT)
#   DEVMODET.EXE       on-target test of Windows XP's IsValidDevmodeW/A
#                      (winspool.drv -> ExSpool): the DEVMODE checks, the name
#                      fix-up, read-only and unreadable pages
#   VERSIONT.EXE       on-target test of ExVersion (kernel32's version functions
#   VERPRB14.DLL       answered by the module that asks): the program,
#   VERPRB11.DLL       VERPRB11.DLL (product 11) and VERPRBD3.DLL get Windows
#   VERPRBD3.DLL       2000's answers, VERPRB14.DLL (product 14, the Office 2010
#   VERPRBXS.DLL       family's) loads past its Windows XP SP3 check and gets
#   VERPRBI6.DLL       Windows XP SP3's, VERPRBXS.DLL (6.0.5824.16384, the XPS
#                      Essentials Pack's) loads past the XPS Document Writer's
#                      VerifyVersionInfoW check and gets Windows XP SP3's,
#                      VERPRBI6.DLL (6.0.2800.1106, IE 6's) gets Windows 2000's;
#                      MSO.DLL, GROOVEEX.DLL and Simple MAPI
#                      outside Office; run again with /given after ExCompatCfg
#                      /set VERSIONT.EXE xpsp3, where VERPRBD3.DLL (whose export
#                      directory names it d3d9.dll) gets the running system's
#   MDUMPT.EXE         on-target comparison of Windows XP's minidump writer and
#                      reader (ExDbghelp, through the system dbghelp.dll) with
#   XPDBGHL.DLL        Windows XP SP3's own dbghelp.dll, byte for byte; XPDBGHL.DLL
#                      is test lab only (staged from $EXW_XP_DBGHELP when that
#                      file exists, never part of the package); the dumps of a
#                      case that differs are kept in \MDUMPS
#   MSXMLT.VBS         on-target test of the XML parsers the installer brings:
#                      MSXML 6.0, which Office's prerequisite check needs, and
#                      MSXML 3.0 SP9, which SharePoint Workspace needs
#   FILETRST.EXE       on-target test of Windows File Protection: does it accept
#                      every protected file, ExWrapper's among them, and does it
#                      put damaged ones right again?
#   MSILOG.REG         Windows Installer verbose-logging policy
#   USERENV.REG        userenv verbose logging (LoadUserProfile diagnostics)
#   \LOGS\             where phase B writes every log (FAT32: readable offline)
#
# A diagnostic run may additionally stage EXADVAES.DLL (the trace build of
# ExAdvapi) with --trace-exadvapi; an ACCEPTANCE run must not, so the machine
# runs exactly what the installer deployed.
#
# Disk layout: an MBR with one FAT32-LBA partition (type 0x0C) starting at
# sector 2048 (1 MiB), the layout Windows 2000 expects on a fixed IDE disk
# (it does not mount an unpartitioned "superfloppy" hard disk). The MBR carries
# a fixed disk signature, so the mount manager keeps giving this disk the same
# drive letter on the same image across runs.
#
# Batch, registry and script files are written with CRLF line endings: cmd.exe
# on Windows 2000 mis-parses labels/GOTO in LF-only batch files, and REGEDIT4
# files are expected to be CRLF.
#
# An UPGRADE run (run-acceptance.sh --upgrade) needs the data disk of an earlier
# run instead: Office was installed onto it (INSTALLLOCATION is the data disk),
# so that disk is copied and only the installer package, the batches and the
# tools on it are replaced (--refresh BASE); its \LOGS folder starts empty.
#
# Usage:
#   build-exwdata.sh [--output IMAGE] [--size-gib N] [--trace-exadvapi]
#   build-exwdata.sh --refresh BASE_IMAGE [--output IMAGE] [--trace-exadvapi]
#   build-exwdata.sh --refresh BASE_IMAGE --in-place --output COPY [--trace-exadvapi]
#     COPY already holds BASE's contents and is refreshed where it is -- for
#     instance a qcow2 overlay of BASE exported as a raw file through FUSE
#     (qemu-storage-daemon ... --export type=fuse,mountpoint=COPY,writable=on),
#     which stores only what the refresh and the run change instead of a
#     second copy of the Office installation (about 2.4 GB).
# Inputs (override with environment variables):
#   EXW_PACKAGE_DIR    default: <repo>/dist/ExWrapperSetup
#   EXW_OFFICE_DIR     default: /home/claude/vm/media/office/OFF
# Requires: sfdisk (fdisk), mkfs.vfat (dosfstools), mtools.
#============================================================================
set -euo pipefail

REPO_DIR="$(cd "$(dirname "$0")/.." && pwd)"
PACKAGE_DIR="${EXW_PACKAGE_DIR:-$REPO_DIR/dist/ExWrapperSetup}"
OFFICE_SOURCE_DIR="${EXW_OFFICE_DIR:-/home/claude/vm/media/office/OFF}"
OUTPUT_IMAGE="/home/claude/vm/exwdata.img"
IMAGE_SIZE_GIB=6
STAGE_TRACE_EXADVAPI=0
REFRESH_BASE_IMAGE=""
REFRESH_IN_PLACE=0

while [ $# -gt 0 ]; do
    case "$1" in
        --output)          OUTPUT_IMAGE="$2"; shift 2 ;;
        --size-gib)        IMAGE_SIZE_GIB="$2"; shift 2 ;;
        --trace-exadvapi)  STAGE_TRACE_EXADVAPI=1; shift ;;
        --refresh)         REFRESH_BASE_IMAGE="$2"; shift 2 ;;
        --in-place)        REFRESH_IN_PLACE=1; shift ;;
        *) echo "unknown argument: $1" >&2; exit 2 ;;
    esac
done

PARTITION_START_SECTOR=2048
PARTITION_BYTE_OFFSET=$((PARTITION_START_SECTOR * 512))
# The disk signature Windows 2000 records in MountedDevices ("EXWD").
DISK_SIGNATURE=0x45585744
# mtools addresses the partition inside the raw image as IMAGE@@OFFSET.
FAT_TARGET="$OUTPUT_IMAGE@@$PARTITION_BYTE_OFFSET"

fail() { echo "ERROR: $*" >&2; exit 1; }

#--- check every input before touching the output --------------------------
[ -f "$PACKAGE_DIR/ExWrapperSetup.exe" ] || fail "no installer package at $PACKAGE_DIR (run build/assemble_package.sh)"
for payload_folder in modules wbem sysaug tools msi45; do
    [ -d "$PACKAGE_DIR/$payload_folder" ] || fail "package folder missing: $PACKAGE_DIR/$payload_folder"
done
if [ -n "$REFRESH_BASE_IMAGE" ]; then
    [ -f "$REFRESH_BASE_IMAGE" ] || fail "--refresh: no base data disk at $REFRESH_BASE_IMAGE"
    [ "$(realpath "$REFRESH_BASE_IMAGE")" != "$(realpath -m "$OUTPUT_IMAGE")" ] \
        || fail "--refresh: the output must be a new image, not the base itself"
    [ "$REFRESH_IN_PLACE" = 0 ] || [ -f "$OUTPUT_IMAGE" ] \
        || fail "--in-place: no copy of the base at $OUTPUT_IMAGE"
else
    [ "$REFRESH_IN_PLACE" = 0 ] || fail "--in-place refreshes a copy: it needs --refresh BASE_IMAGE"

    [ -f "$OFFICE_SOURCE_DIR/setup.exe" ] || fail "no Office source (setup.exe) at $OFFICE_SOURCE_DIR"
fi
[ -f "$PACKAGE_DIR/xpsys/msxml6.dll" ] \
    || fail "the package has no MSXML 6.0, which Office's setup asks for: run tools/xp_system_payload.py and assemble it again"
AESTEST_BINARY="$REPO_DIR/build/aesprovtest.exe"
[ -f "$AESTEST_BINARY" ] || fail "missing $AESTEST_BINARY (run build/build.sh)"
OFFSMOKE_BINARY="$REPO_DIR/build/officesmoke.exe"
[ -f "$OFFSMOKE_BINARY" ] || fail "missing $OFFSMOKE_BINARY (run build/build.sh)"
FILECOPY_BINARY="$REPO_DIR/build/filecopytest.exe"
[ -f "$FILECOPY_BINARY" ] || fail "missing $FILECOPY_BINARY (run build/build.sh)"
CRYPT32_TEST_BINARY="$REPO_DIR/build/crypt32test.exe"
[ -f "$CRYPT32_TEST_BINARY" ] || fail "missing $CRYPT32_TEST_BINARY (run build/build.sh)"
FAULTREP_TEST_BINARY="$REPO_DIR/build/faultreptest.exe"
[ -f "$FAULTREP_TEST_BINARY" ] || fail "missing $FAULTREP_TEST_BINARY (run build/build.sh)"
NLSINVARIANT_TEST_BINARY="$REPO_DIR/build/nlsinvarianttest.exe"
[ -f "$NLSINVARIANT_TEST_BINARY" ] || fail "missing $NLSINVARIANT_TEST_BINARY (run build/build.sh)"
OLEI8_BINARY="$REPO_DIR/build/oleauti8test.exe"
[ -f "$OLEI8_BINARY" ] || fail "missing $OLEI8_BINARY (run build/build.sh)"
XP_OLEAUT32_REFERENCE="${EXW_XP_OLEAUT32:-/tmp/claude-0/xpref/OLEAUT32.XPSP3.DLL}"
IPHLPAPI_TEST_BINARY="$REPO_DIR/build/iphlpapitest.exe"
[ -f "$IPHLPAPI_TEST_BINARY" ] || fail "missing $IPHLPAPI_TEST_BINARY (run build/build.sh)"
CONNECTEX_TEST_BINARY="$REPO_DIR/build/connectextest.exe"
[ -f "$CONNECTEX_TEST_BINARY" ] || fail "missing $CONNECTEX_TEST_BINARY (run build/build.sh)"
TCPTABLE_TEST_BINARY="$REPO_DIR/build/tcptabletest.exe"
[ -f "$TCPTABLE_TEST_BINARY" ] || fail "missing $TCPTABLE_TEST_BINARY (run build/build.sh)"
ADAPTERS_TEST_BINARY="$REPO_DIR/build/adaptersaddrtest.exe"
[ -f "$ADAPTERS_TEST_BINARY" ] || fail "missing $ADAPTERS_TEST_BINARY (run build/build.sh)"
ADDRINFO_TEST_BINARY="$REPO_DIR/build/addrinfotest.exe"
[ -f "$ADDRINFO_TEST_BINARY" ] || fail "missing $ADDRINFO_TEST_BINARY (run build/build.sh)"
LOOKUPS_TEST_BINARY="$REPO_DIR/build/xplookupstest.exe"
[ -f "$LOOKUPS_TEST_BINARY" ] || fail "missing $LOOKUPS_TEST_BINARY (run build/build.sh)"
WMIFLAGS_TEST_BINARY="$REPO_DIR/build/wmiflagstest.exe"
[ -f "$WMIFLAGS_TEST_BINARY" ] || fail "missing $WMIFLAGS_TEST_BINARY (run build/build.sh)"
JOBCLOSE_TEST_BINARY="$REPO_DIR/build/jobclosetest.exe"
[ -f "$JOBCLOSE_TEST_BINARY" ] || fail "missing $JOBCLOSE_TEST_BINARY (run build/build.sh)"
CERTSHA2_TEST_BINARY="$REPO_DIR/build/certsha2test.exe"
[ -f "$CERTSHA2_TEST_BINARY" ] || fail "missing $CERTSHA2_TEST_BINARY (run build/build.sh)"
NLA_TEST_BINARY="$REPO_DIR/build/nlatest.exe"
[ -f "$NLA_TEST_BINARY" ] || fail "missing $NLA_TEST_BINARY (run build/build.sh)"
DROPSHADOW_TEST_BINARY="$REPO_DIR/build/dropshadowtest.exe"
[ -f "$DROPSHADOW_TEST_BINARY" ] || fail "missing $DROPSHADOW_TEST_BINARY (run build/build.sh)"
ALPHA_ICON_TEST_BINARY="$REPO_DIR/build/alphaicontest.exe"
[ -f "$ALPHA_ICON_TEST_BINARY" ] || fail "missing $ALPHA_ICON_TEST_BINARY (run build/build.sh)"
SHELL_ATTRIBUTES_TEST_BINARY="$REPO_DIR/build/shellattrtest.exe"
[ -f "$SHELL_ATTRIBUTES_TEST_BINARY" ] || fail "missing $SHELL_ATTRIBUTES_TEST_BINARY (run build/build.sh)"
COMMON_CONTROLS_6_TEST_BINARY="$REPO_DIR/build/cc6test.exe"
[ -f "$COMMON_CONTROLS_6_TEST_BINARY" ] || fail "missing $COMMON_CONTROLS_6_TEST_BINARY (run build/build.sh)"
COMMON_CONTROLS_5_TEST_BINARY="$REPO_DIR/build/cc5test.exe"
[ -f "$COMMON_CONTROLS_5_TEST_BINARY" ] || fail "missing $COMMON_CONTROLS_5_TEST_BINARY (run build/build.sh)"
VERSIONED_CLASS_TEST_BINARY="$REPO_DIR/build/vclstest.exe"
[ -f "$VERSIONED_CLASS_TEST_BINARY" ] || fail "missing $VERSIONED_CLASS_TEST_BINARY (run build/build.sh)"
VERSIONED_CLASS_MIXED_TEST_BINARY="$REPO_DIR/build/vclsmix.exe"
[ -f "$VERSIONED_CLASS_MIXED_TEST_BINARY" ] || fail "missing $VERSIONED_CLASS_MIXED_TEST_BINARY (run build/build.sh)"
VERSIONED_CLASS_TEST_DLL="$REPO_DIR/build/vclsdll.dll"
[ -f "$VERSIONED_CLASS_TEST_DLL" ] || fail "missing $VERSIONED_CLASS_TEST_DLL (run build/build.sh)"
VERSIONED_CLASS_LAZY_TEST_BINARY="$REPO_DIR/build/vclslazy.exe"
[ -f "$VERSIONED_CLASS_LAZY_TEST_BINARY" ] || fail "missing $VERSIONED_CLASS_LAZY_TEST_BINARY (run build/build.sh)"
PROCESS_END_TEST_BINARY="$REPO_DIR/build/processendtest.exe"
[ -f "$PROCESS_END_TEST_BINARY" ] || fail "missing $PROCESS_END_TEST_BINARY (run build/build.sh)"
PROCESS_END_TEST_DLL="$REPO_DIR/build/processendtest.dll"
[ -f "$PROCESS_END_TEST_DLL" ] || fail "missing $PROCESS_END_TEST_DLL (run build/build.sh)"
IMAGE_LIST_TEST_BINARY="$REPO_DIR/build/imageliststest.exe"
[ -f "$IMAGE_LIST_TEST_BINARY" ] || fail "missing $IMAGE_LIST_TEST_BINARY (run build/build.sh)"
INF_REGISTER_TEST_BINARY="$REPO_DIR/build/infregistertest.exe"
[ -f "$INF_REGISTER_TEST_BINARY" ] || fail "missing $INF_REGISTER_TEST_BINARY (run build/build.sh)"
INF_REGISTER_TEST_DLL="$REPO_DIR/build/infregistertest.dll"
[ -f "$INF_REGISTER_TEST_DLL" ] || fail "missing $INF_REGISTER_TEST_DLL (run build/build.sh)"
DRIVER_POLICY_TEST_BINARY="$REPO_DIR/build/driverpolicytest.exe"
[ -f "$DRIVER_POLICY_TEST_BINARY" ] || fail "missing $DRIVER_POLICY_TEST_BINARY (run build/build.sh)"
SHELL_ITEMS_TEST_BINARY="$REPO_DIR/build/shellitemstest.exe"
[ -f "$SHELL_ITEMS_TEST_BINARY" ] || fail "missing $SHELL_ITEMS_TEST_BINARY (run build/build.sh)"
DELEGATE_FOLDER_TEST_BINARY="$REPO_DIR/build/delegatefoldertest.exe"
[ -f "$DELEGATE_FOLDER_TEST_BINARY" ] || fail "missing $DELEGATE_FOLDER_TEST_BINARY (run build/build.sh)"
DELEGATE_FOLDER_TEST_DLL="$REPO_DIR/build/delegatefoldertest.dll"
[ -f "$DELEGATE_FOLDER_TEST_DLL" ] || fail "missing $DELEGATE_FOLDER_TEST_DLL (run build/build.sh)"
KNOWN_DLL_RULE_TEST_BINARY="$REPO_DIR/build/knowndlltest.exe"
[ -f "$KNOWN_DLL_RULE_TEST_BINARY" ] || fail "missing $KNOWN_DLL_RULE_TEST_BINARY (run build/build.sh)"
MEDIA_FORMAT_TEST_BINARY="$REPO_DIR/build/wmftest.exe"
[ -f "$MEDIA_FORMAT_TEST_BINARY" ] || fail "missing $MEDIA_FORMAT_TEST_BINARY (run build/build.sh)"
INK_TEST_BINARY="$REPO_DIR/build/inktest.exe"
[ -f "$INK_TEST_BINARY" ] || fail "missing $INK_TEST_BINARY (run build/build.sh)"
XP_PROGRAMS_TEST_BINARY="$REPO_DIR/build/xpprogramstest.exe"
[ -f "$XP_PROGRAMS_TEST_BINARY" ] || fail "missing $XP_PROGRAMS_TEST_BINARY (run build/build.sh)"
MANY_PROGRAMS_TEST_BINARY="$REPO_DIR/build/manyappstest.exe"
[ -f "$MANY_PROGRAMS_TEST_BINARY" ] || fail "missing $MANY_PROGRAMS_TEST_BINARY (run build/build.sh)"
COMPOSITED_TEST_BINARY="$REPO_DIR/build/compositedtest.exe"
[ -f "$COMPOSITED_TEST_BINARY" ] || fail "missing $COMPOSITED_TEST_BINARY (run build/build.sh)"
SUSPEND_TEST_BINARY="$REPO_DIR/build/suspendprocesstest.exe"
[ -f "$SUSPEND_TEST_BINARY" ] || fail "missing $SUSPEND_TEST_BINARY (run build/build.sh)"
FAST_CALL_TEST_BINARY="$REPO_DIR/build/fastcalltest.exe"
[ -f "$FAST_CALL_TEST_BINARY" ] || fail "missing $FAST_CALL_TEST_BINARY (run build/build.sh)"
PROCESSOR_FEATURE_TEST_BINARY="$REPO_DIR/build/procfeaturetest.exe"
[ -f "$PROCESSOR_FEATURE_TEST_BINARY" ] || fail "missing $PROCESSOR_FEATURE_TEST_BINARY (run build/build.sh)"
WAIT_ALL_TEST_BINARY="$REPO_DIR/build/waitalltest.exe"
[ -f "$WAIT_ALL_TEST_BINARY" ] || fail "missing $WAIT_ALL_TEST_BINARY (run build/build.sh)"
EXTENDED_PROCESS_TEST_BINARY="$REPO_DIR/build/extprocinfotest.exe"
[ -f "$EXTENDED_PROCESS_TEST_BINARY" ] || fail "missing $EXTENDED_PROCESS_TEST_BINARY (run build/build.sh)"
EXTENDED_HANDLE_TEST_BINARY="$REPO_DIR/build/exthandletest.exe"
[ -f "$EXTENDED_HANDLE_TEST_BINARY" ] || fail "missing $EXTENDED_HANDLE_TEST_BINARY (run build/build.sh)"
PROCESS_NAME_TEST_BINARY="$REPO_DIR/build/procnametest.exe"
[ -f "$PROCESS_NAME_TEST_BINARY" ] || fail "missing $PROCESS_NAME_TEST_BINARY (run build/build.sh)"
PROCESS_IMAGE_TEST_BINARY="$REPO_DIR/build/procimagetest.exe"
[ -f "$PROCESS_IMAGE_TEST_BINARY" ] || fail "missing $PROCESS_IMAGE_TEST_BINARY (run build/build.sh)"
STACK_TRACE_TEST_BINARY="$REPO_DIR/build/stacktracetest.exe"
[ -f "$STACK_TRACE_TEST_BINARY" ] || fail "missing $STACK_TRACE_TEST_BINARY (run build/build.sh)"
SID_STRING_TEST_BINARY="$REPO_DIR/build/sidstringtest.exe"
[ -f "$SID_STRING_TEST_BINARY" ] || fail "missing $SID_STRING_TEST_BINARY (run build/build.sh)"
IMAGE_BASE_TEST_BINARY="$REPO_DIR/build/imagebasetest.exe"
[ -f "$IMAGE_BASE_TEST_BINARY" ] || fail "missing $IMAGE_BASE_TEST_BINARY (run build/build.sh)"
NO_IMPORT_TEST_BINARY="$REPO_DIR/build/noimporttest.exe"
[ -f "$NO_IMPORT_TEST_BINARY" ] || fail "missing $NO_IMPORT_TEST_BINARY (run build/build.sh)"
FIBER_TEST_BINARY="$REPO_DIR/build/fibertest.exe"
[ -f "$FIBER_TEST_BINARY" ] || fail "missing $FIBER_TEST_BINARY (run build/build.sh)"
ATTACH_CONSOLE_TEST_BINARY="$REPO_DIR/build/attachconsoletest.exe"
[ -f "$ATTACH_CONSOLE_TEST_BINARY" ] || fail "missing $ATTACH_CONSOLE_TEST_BINARY (run build/build.sh)"
LAYER_TEST_BINARY="$REPO_DIR/build/layerinh.exe"
[ -f "$LAYER_TEST_BINARY" ] || fail "missing $LAYER_TEST_BINARY (run build/build.sh)"
LAYER_CONSOLE_TEST_BINARY="$REPO_DIR/build/layercon.exe"
[ -f "$LAYER_CONSOLE_TEST_BINARY" ] || fail "missing $LAYER_CONSOLE_TEST_BINARY (run build/build.sh)"
WTS_SESSION_TEST_BINARY="$REPO_DIR/build/wtssessiontest.exe"
[ -f "$WTS_SESSION_TEST_BINARY" ] || fail "missing $WTS_SESSION_TEST_BINARY (run build/build.sh)"
SESSION_CHANGE_TEST_BINARY="$REPO_DIR/build/svcsessiontest.exe"
[ -f "$SESSION_CHANGE_TEST_BINARY" ] || fail "missing $SESSION_CHANGE_TEST_BINARY (run build/build.sh)"
POWER_BUTTON_TEST_BINARY="$REPO_DIR/build/powerbuttontest.exe"
[ -f "$POWER_BUTTON_TEST_BINARY" ] || fail "missing $POWER_BUTTON_TEST_BINARY (run build/build.sh)"
RAWINPUT_TEST_BINARY="$REPO_DIR/build/rawinputtest.exe"
[ -f "$RAWINPUT_TEST_BINARY" ] || fail "missing $RAWINPUT_TEST_BINARY (run build/build.sh)"
RAWPOINTER_TEST_BINARY="$REPO_DIR/build/rawpointertest.exe"
[ -f "$RAWPOINTER_TEST_BINARY" ] || fail "missing $RAWPOINTER_TEST_BINARY (run build/build.sh)"
IDE_SEARCH_TEST_BINARY="$REPO_DIR/build/idesearchtest.exe"
[ -f "$IDE_SEARCH_TEST_BINARY" ] || fail "missing $IDE_SEARCH_TEST_BINARY (run build/build.sh)"
SERVICE_JOIN_TEST_BINARY="$REPO_DIR/build/servicejointest.exe"
[ -f "$SERVICE_JOIN_TEST_BINARY" ] || fail "missing $SERVICE_JOIN_TEST_BINARY (run build/build.sh)"
CREDUI_TEST_BINARY="$REPO_DIR/build/creduitest.exe"
[ -f "$CREDUI_TEST_BINARY" ] || fail "missing $CREDUI_TEST_BINARY (run build/build.sh)"
STGOPTIONS_TEST_BINARY="$REPO_DIR/build/stgoptstest.exe"
[ -f "$STGOPTIONS_TEST_BINARY" ] || fail "missing $STGOPTIONS_TEST_BINARY (run build/build.sh)"
XPNAMES_TEST_BINARY="$REPO_DIR/build/xpnamestest.exe"
[ -f "$XPNAMES_TEST_BINARY" ] || fail "missing $XPNAMES_TEST_BINARY (run build/build.sh)"
XPEXPORTS_TEST_BINARY="$REPO_DIR/build/xpexportstest.exe"
[ -f "$XPEXPORTS_TEST_BINARY" ] || fail "missing $XPEXPORTS_TEST_BINARY (run build/build.sh)"
XP_KERNEL32_TEST_BINARY="$REPO_DIR/build/xpkernel32test.exe"
[ -f "$XP_KERNEL32_TEST_BINARY" ] || fail "missing $XP_KERNEL32_TEST_BINARY (run build/build.sh)"
XP_EXPORTS2_TEST_BINARY="$REPO_DIR/build/xpexports2test.exe"
[ -f "$XP_EXPORTS2_TEST_BINARY" ] || fail "missing $XP_EXPORTS2_TEST_BINARY (run build/build.sh)"
XP_LOCALIZED_NAME_TEST_BINARY="$REPO_DIR/build/xplocalizednametest.exe"
[ -f "$XP_LOCALIZED_NAME_TEST_BINARY" ] || fail "missing $XP_LOCALIZED_NAME_TEST_BINARY (run build/build.sh)"
VISTA_EH_TEST_BINARY="$REPO_DIR/build/vistaehtest.exe"
[ -f "$VISTA_EH_TEST_BINARY" ] || fail "missing $VISTA_EH_TEST_BINARY (run build/build.sh)"
XP_MSVCRT3_TEST_BINARY="$REPO_DIR/build/xpmsvcrt3test.exe"
[ -f "$XP_MSVCRT3_TEST_BINARY" ] || fail "missing $XP_MSVCRT3_TEST_BINARY (run build/build.sh)"
XP_NTDLL3_TEST_BINARY="$REPO_DIR/build/xpntdll3test.exe"
[ -f "$XP_NTDLL3_TEST_BINARY" ] || fail "missing $XP_NTDLL3_TEST_BINARY (run build/build.sh)"
TRACE_GUIDS_TEST_BINARY="$REPO_DIR/build/tracegtest.exe"
[ -f "$TRACE_GUIDS_TEST_BINARY" ] || fail "missing $TRACE_GUIDS_TEST_BINARY (run build/build.sh)"
XP_SETUPAPI_TEST_BINARY="$REPO_DIR/build/xpsetupapitest.exe"
[ -f "$XP_SETUPAPI_TEST_BINARY" ] || fail "missing $XP_SETUPAPI_TEST_BINARY (run build/build.sh)"
CATALOG_REMOVE_TEST_BINARY="$REPO_DIR/build/catremovetest.exe"
[ -f "$CATALOG_REMOVE_TEST_BINARY" ] || fail "missing $CATALOG_REMOVE_TEST_BINARY (run build/build.sh)"
RPC_UNREGISTER_TEST_BINARY="$REPO_DIR/build/rpcunregistertest.exe"
RPC_CALLER_TEST_BINARY="$REPO_DIR/build/rpccallertest.exe"
[ -f "$RPC_UNREGISTER_TEST_BINARY" ] || fail "missing $RPC_UNREGISTER_TEST_BINARY (run build/build.sh)"
[ -f "$RPC_CALLER_TEST_BINARY" ] || fail "missing $RPC_CALLER_TEST_BINARY (run build/build.sh)"
LOGON_USER_EX_TEST_BINARY="$REPO_DIR/build/logonuserextest.exe"
[ -f "$LOGON_USER_EX_TEST_BINARY" ] || fail "missing $LOGON_USER_EX_TEST_BINARY (run build/build.sh)"
KERNEL_VERSION_TEST_BINARY="$REPO_DIR/build/kernelversiontest.exe"
[ -f "$KERNEL_VERSION_TEST_BINARY" ] || fail "missing $KERNEL_VERSION_TEST_BINARY (run build/build.sh)"
MSI_UI_TEST_BINARY="$REPO_DIR/build/msiuitest.exe"
[ -f "$MSI_UI_TEST_BINARY" ] || fail "missing $MSI_UI_TEST_BINARY (run build/build.sh)"
MSI_UI_TEST_PACKAGE1="$REPO_DIR/build/msiui1.msi"
[ -f "$MSI_UI_TEST_PACKAGE1" ] || fail "missing $MSI_UI_TEST_PACKAGE1 (run build/build.sh)"
MSI_UI_TEST_PACKAGE2="$REPO_DIR/build/msiui2.msi"
[ -f "$MSI_UI_TEST_PACKAGE2" ] || fail "missing $MSI_UI_TEST_PACKAGE2 (run build/build.sh)"
MSI_UI_TEST_PACKAGE3="$REPO_DIR/build/msiui3.msi"
[ -f "$MSI_UI_TEST_PACKAGE3" ] || fail "missing $MSI_UI_TEST_PACKAGE3 (run build/build.sh)"
PACKAGE_VERSION_TEST_BINARY="$REPO_DIR/build/packageversiontest.exe"
[ -f "$PACKAGE_VERSION_TEST_BINARY" ] || fail "missing $PACKAGE_VERSION_TEST_BINARY (run build/build.sh)"
PACKAGE_VERSION_TEST_PACKAGES="pkgany pkgxp pkgnew pkgask pkgold pkgx64 pkgrst pkgnt7"
for package in $PACKAGE_VERSION_TEST_PACKAGES; do
    [ -f "$REPO_DIR/build/$package.msi" ] || fail "missing $REPO_DIR/build/$package.msi (run build/build.sh)"
done
NEWER_NT_TEST_BINARY="$REPO_DIR/build/newernttest.exe"
[ -f "$NEWER_NT_TEST_BINARY" ] || fail "missing $NEWER_NT_TEST_BINARY (run build/build.sh)"
NEWER_NT_CONSOLE_BINARY="$REPO_DIR/build/newernttest_console.exe"
[ -f "$NEWER_NT_CONSOLE_BINARY" ] || fail "missing $NEWER_NT_CONSOLE_BINARY (run build/build.sh)"
PRINT_DRIVER_TEST_BINARY="$REPO_DIR/build/printdrivertest.exe"
[ -f "$PRINT_DRIVER_TEST_BINARY" ] || fail "missing $PRINT_DRIVER_TEST_BINARY (run build/build.sh)"
SSE2_MATH_TEST_BINARY="$REPO_DIR/build/sse2mathtest.exe"
[ -f "$SSE2_MATH_TEST_BINARY" ] || fail "missing $SSE2_MATH_TEST_BINARY (run build/build.sh)"
ACCOUNT_NAME_TEST_BINARY="$REPO_DIR/build/acctnametest.exe"
[ -f "$ACCOUNT_NAME_TEST_BINARY" ] || fail "missing $ACCOUNT_NAME_TEST_BINARY (run build/build.sh)"
SERVICE_ACCOUNT_TEST_BINARY="$REPO_DIR/build/serviceaccounttest.exe"
[ -f "$SERVICE_ACCOUNT_TEST_BINARY" ] || fail "missing $SERVICE_ACCOUNT_TEST_BINARY (run build/build.sh)"
FILE_TRUST_TEST_BINARY="$REPO_DIR/build/filetrusttest.exe"
[ -f "$FILE_TRUST_TEST_BINARY" ] || fail "missing $FILE_TRUST_TEST_BINARY (run build/build.sh)"
SAFER_TOKEN_TEST_BINARY="$REPO_DIR/build/safertokentest.exe"
[ -f "$SAFER_TOKEN_TEST_BINARY" ] || fail "missing $SAFER_TOKEN_TEST_BINARY (run build/build.sh)"
SERVICE_PROFILE_TEST_BINARY="$REPO_DIR/build/svcprofiletest.exe"
[ -f "$SERVICE_PROFILE_TEST_BINARY" ] || fail "missing $SERVICE_PROFILE_TEST_BINARY (run build/build.sh)"
KASPERSKY_USER_TEST_BINARY="$REPO_DIR/build/kavusertest.exe"
[ -f "$KASPERSKY_USER_TEST_BINARY" ] || fail "missing $KASPERSKY_USER_TEST_BINARY (run build/build.sh)"
SYSTEM_PARAMETERS_TEST_BINARY="$REPO_DIR/build/sysparamtest.exe"
[ -f "$SYSTEM_PARAMETERS_TEST_BINARY" ] || fail "missing $SYSTEM_PARAMETERS_TEST_BINARY (run build/build.sh)"
TEXT_SERVICES_TEST_BINARY="$REPO_DIR/build/tsftest.exe"
[ -f "$TEXT_SERVICES_TEST_BINARY" ] || fail "missing $TEXT_SERVICES_TEST_BINARY (run build/build.sh)"
XP_KERNEL_EXPORTS_TEST_BINARY="$REPO_DIR/build/xpkexportstest.exe"
[ -f "$XP_KERNEL_EXPORTS_TEST_BINARY" ] || fail "missing $XP_KERNEL_EXPORTS_TEST_BINARY (run build/build.sh)"
XP_KERNEL_EXPORTS_TEST_DRIVER="$REPO_DIR/build/xpkexportstest.sys"
[ -f "$XP_KERNEL_EXPORTS_TEST_DRIVER" ] || fail "missing $XP_KERNEL_EXPORTS_TEST_DRIVER (run build/build.sh)"
XP_KERNEL_EXPORTS_TEST_DRIVER2="$REPO_DIR/build/xpkexportstest2.sys"
[ -f "$XP_KERNEL_EXPORTS_TEST_DRIVER2" ] || fail "missing $XP_KERNEL_EXPORTS_TEST_DRIVER2 (run build/build.sh)"
XP_KERNEL_EXPORTS_TEST_DRIVER3="$REPO_DIR/build/xpkexportstest3.sys"
[ -f "$XP_KERNEL_EXPORTS_TEST_DRIVER3" ] || fail "missing $XP_KERNEL_EXPORTS_TEST_DRIVER3 (run build/build.sh)"
XP_WMI_PROVIDER_TEST_BINARY="$REPO_DIR/build/xpwmiprovidertest.exe"
[ -f "$XP_WMI_PROVIDER_TEST_BINARY" ] || fail "missing $XP_WMI_PROVIDER_TEST_BINARY (run build/build.sh)"
XP_WMI_PROVIDER_TEST_DRIVER="$REPO_DIR/build/xpwmiprovidertest.sys"
[ -f "$XP_WMI_PROVIDER_TEST_DRIVER" ] || fail "missing $XP_WMI_PROVIDER_TEST_DRIVER (run build/build.sh)"
XP_TRACE_TEST_BINARY="$REPO_DIR/build/xptracetest.exe"
[ -f "$XP_TRACE_TEST_BINARY" ] || fail "missing $XP_TRACE_TEST_BINARY (run build/build.sh)"
XP_TRACE_TEST_DRIVER="$REPO_DIR/build/xptracetest.sys"
[ -f "$XP_TRACE_TEST_DRIVER" ] || fail "missing $XP_TRACE_TEST_DRIVER (run build/build.sh)"
XP_CODES_TEST_BINARY="$REPO_DIR/build/xpcontrolcodestest.exe"
[ -f "$XP_CODES_TEST_BINARY" ] || fail "missing $XP_CODES_TEST_BINARY (run build/build.sh)"
XP_WMI_CLASSES_TEST_BINARY="$REPO_DIR/build/xpwmiclassestest.exe"
[ -f "$XP_WMI_CLASSES_TEST_BINARY" ] || fail "missing $XP_WMI_CLASSES_TEST_BINARY (run build/build.sh)"
XP_WMI_FAILING_PROVIDER="$REPO_DIR/build/xpwmifailingprovider.dll"
[ -f "$XP_WMI_FAILING_PROVIDER" ] || fail "missing $XP_WMI_FAILING_PROVIDER (run build/build.sh)"
XP_WMI_SCRIPT_TEST="$REPO_DIR/test/xpwmiscripttest.vbs"
[ -f "$XP_WMI_SCRIPT_TEST" ] || fail "missing $XP_WMI_SCRIPT_TEST"
XP_PNP_TEST_BINARY="$REPO_DIR/build/xppnpdrivertest.exe"
[ -f "$XP_PNP_TEST_BINARY" ] || fail "missing $XP_PNP_TEST_BINARY (run build/build.sh)"
XP_PNP_TEST_DRIVER="$REPO_DIR/build/xppnpdrivertest.sys"
[ -f "$XP_PNP_TEST_DRIVER" ] || fail "missing $XP_PNP_TEST_DRIVER (run build/build.sh)"
XP_PNP_TEST_W2K_DRIVER="$REPO_DIR/build/xppnpdrivertest0.sys"
[ -f "$XP_PNP_TEST_W2K_DRIVER" ] || fail "missing $XP_PNP_TEST_W2K_DRIVER (run build/build.sh)"
XP_DRIVER_SETTINGS_TEST_BINARY="$REPO_DIR/build/xpdrvsettingstest.exe"
[ -f "$XP_DRIVER_SETTINGS_TEST_BINARY" ] || fail "missing $XP_DRIVER_SETTINGS_TEST_BINARY (run build/build.sh)"
XP_DRIVER_SETTINGS_TEST_DRIVER="$REPO_DIR/build/xpdrvsettingstest.sys"
[ -f "$XP_DRIVER_SETTINGS_TEST_DRIVER" ] || fail "missing $XP_DRIVER_SETTINGS_TEST_DRIVER (run build/build.sh)"
XP_HID_PRESENCE_TEST_BINARY="$REPO_DIR/build/xphidpresencetest.exe"
[ -f "$XP_HID_PRESENCE_TEST_BINARY" ] || fail "missing $XP_HID_PRESENCE_TEST_BINARY (run build/build.sh)"
XP_HID_PRESENCE_TEST_DRIVER="$REPO_DIR/build/xphidpresencetest.sys"
[ -f "$XP_HID_PRESENCE_TEST_DRIVER" ] || fail "missing $XP_HID_PRESENCE_TEST_DRIVER (run build/build.sh)"
DEVICE_RESTART_TEST_BINARY="$REPO_DIR/build/devicerestarttest.exe"
[ -f "$DEVICE_RESTART_TEST_BINARY" ] || fail "missing $DEVICE_RESTART_TEST_BINARY (run build/build.sh)"
DEVICE_RESTART_TEST_DRIVER="$REPO_DIR/build/devicerestarttest.sys"
[ -f "$DEVICE_RESTART_TEST_DRIVER" ] || fail "missing $DEVICE_RESTART_TEST_DRIVER (run build/build.sh)"
DRIVER_MODELS_TEST_BINARY="$REPO_DIR/build/drivermodelstest.exe"
[ -f "$DRIVER_MODELS_TEST_BINARY" ] || fail "missing $DRIVER_MODELS_TEST_BINARY (run build/build.sh)"
USB_DESCRIPTORS_TEST_BINARY="$REPO_DIR/build/usbmsdescriptorstest.exe"
[ -f "$USB_DESCRIPTORS_TEST_BINARY" ] || fail "missing $USB_DESCRIPTORS_TEST_BINARY (run build/build.sh)"
SDDL_TEXT_TEST_BINARY="$REPO_DIR/build/sddltexttest.exe"
[ -f "$SDDL_TEXT_TEST_BINARY" ] || fail "missing $SDDL_TEXT_TEST_BINARY (run build/build.sh)"
USER_NAME_TEST_BINARY="$REPO_DIR/build/usernametest.exe"
[ -f "$USER_NAME_TEST_BINARY" ] || fail "missing $USER_NAME_TEST_BINARY (run build/build.sh)"
MODULE_REFERENCE_TEST_BINARY="$REPO_DIR/build/modulereftest.exe"
[ -f "$MODULE_REFERENCE_TEST_BINARY" ] || fail "missing $MODULE_REFERENCE_TEST_BINARY (run build/build.sh)"
HIVE_UNLOAD_TEST_BINARY="$REPO_DIR/build/hiveunloadtest.exe"
[ -f "$HIVE_UNLOAD_TEST_BINARY" ] || fail "missing $HIVE_UNLOAD_TEST_BINARY (run build/build.sh)"
SHORT_NAME_TEST_BINARY="$REPO_DIR/build/shortnametest.exe"
[ -f "$SHORT_NAME_TEST_BINARY" ] || fail "missing $SHORT_NAME_TEST_BINARY (run build/build.sh)"
XP_BASE_FUNCTIONS_TEST_BINARY="$REPO_DIR/build/xpbasefunctionstest.exe"
[ -f "$XP_BASE_FUNCTIONS_TEST_BINARY" ] || fail "missing $XP_BASE_FUNCTIONS_TEST_BINARY (run build/build.sh)"
XP_BASE_FUNCTIONS_DLL_TEST_BINARY="$REPO_DIR/build/xpbasefunctionstest.dll"
[ -f "$XP_BASE_FUNCTIONS_DLL_TEST_BINARY" ] || fail "missing $XP_BASE_FUNCTIONS_DLL_TEST_BINARY (run build/build.sh)"
IDLE_TASK_TEST_BINARY="$REPO_DIR/build/idletasktest.exe"
[ -f "$IDLE_TASK_TEST_BINARY" ] || fail "missing $IDLE_TASK_TEST_BINARY (run build/build.sh)"
XP_CREDENTIAL_TEST_BINARY="$REPO_DIR/build/xpcredentialtest.exe"
[ -f "$XP_CREDENTIAL_TEST_BINARY" ] || fail "missing $XP_CREDENTIAL_TEST_BINARY (run build/build.sh)"
SAFER_POLICY_TEST_BINARY="$REPO_DIR/build/saferpolicytest.exe"
[ -f "$SAFER_POLICY_TEST_BINARY" ] || fail "missing $SAFER_POLICY_TEST_BINARY (run build/build.sh)"
DNS_CONFIGURATION_TEST_BINARY="$REPO_DIR/build/dnsconfigtest.exe"
[ -f "$DNS_CONFIGURATION_TEST_BINARY" ] || fail "missing $DNS_CONFIGURATION_TEST_BINARY (run build/build.sh)"
AUTOPLAY_TEST_BINARY="$REPO_DIR/build/autoplaytest.exe"
[ -f "$AUTOPLAY_TEST_BINARY" ] || fail "missing $AUTOPLAY_TEST_BINARY (run build/build.sh)"
CONSOLE_NOTIFICATION_TEST_BINARY="$REPO_DIR/build/consolenotificationtest.exe"
[ -f "$CONSOLE_NOTIFICATION_TEST_BINARY" ] || fail "missing $CONSOLE_NOTIFICATION_TEST_BINARY (run build/build.sh)"
SERVICE_HOST_TEST_BINARY="$REPO_DIR/build/servicehosttest.exe"
[ -f "$SERVICE_HOST_TEST_BINARY" ] || fail "missing $SERVICE_HOST_TEST_BINARY (run build/build.sh)"
SERVICE_HOST_TEST_XP_SERVICE="$REPO_DIR/build/servicehosttest_xp.dll"
[ -f "$SERVICE_HOST_TEST_XP_SERVICE" ] || fail "missing $SERVICE_HOST_TEST_XP_SERVICE (run build/build.sh)"
SERVICE_HOST_TEST_W2K_SERVICE="$REPO_DIR/build/servicehosttest_2000.dll"
[ -f "$SERVICE_HOST_TEST_W2K_SERVICE" ] || fail "missing $SERVICE_HOST_TEST_W2K_SERVICE (run build/build.sh)"
XP_DUALVIEW_TEST_BINARY="$REPO_DIR/build/xpdualviewtest.exe"
[ -f "$XP_DUALVIEW_TEST_BINARY" ] || fail "missing $XP_DUALVIEW_TEST_BINARY (run build/build.sh)"
XP_DUALVIEW_TEST_MINIPORT="$REPO_DIR/build/xpdualviewtest.sys"
[ -f "$XP_DUALVIEW_TEST_MINIPORT" ] || fail "missing $XP_DUALVIEW_TEST_MINIPORT (run build/build.sh)"
XP_DUALVIEW_TEST_DISPLAY_DRIVER="$REPO_DIR/build/xpdualviewtest_display.dll"
[ -f "$XP_DUALVIEW_TEST_DISPLAY_DRIVER" ] || fail "missing $XP_DUALVIEW_TEST_DISPLAY_DRIVER (run build/build.sh)"
HTTP_API_TEST_BINARY="$REPO_DIR/build/httpapitest.exe"
[ -f "$HTTP_API_TEST_BINARY" ] || fail "missing $HTTP_API_TEST_BINARY (run build/build.sh)"
DEVMODE_TEST_BINARY="$REPO_DIR/build/devmodetest.exe"
[ -f "$DEVMODE_TEST_BINARY" ] || fail "missing $DEVMODE_TEST_BINARY (run build/build.sh)"
UXTHEME_TEST_BINARY="$REPO_DIR/build/uxthemetest.exe"
[ -f "$UXTHEME_TEST_BINARY" ] || fail "missing $UXTHEME_TEST_BINARY (run build/build.sh)"
UXTHEME_TEST_THEME="$REPO_DIR/build/uxthemetest_theme.mss"
[ -f "$UXTHEME_TEST_THEME" ] || fail "missing $UXTHEME_TEST_THEME (run build/build.sh)"
D3D9_TEST_BINARY="$REPO_DIR/build/d3d9test.exe"
[ -f "$D3D9_TEST_BINARY" ] || fail "missing $D3D9_TEST_BINARY (run build/build.sh)"
ADSSD_TEST_BINARY="$REPO_DIR/build/adssdtest.exe"
[ -f "$ADSSD_TEST_BINARY" ] || fail "missing $ADSSD_TEST_BINARY (run build/build.sh)"
VERSION_TEST_BINARY="$REPO_DIR/build/versiontest.exe"
[ -f "$VERSION_TEST_BINARY" ] || fail "missing $VERSION_TEST_BINARY (run build/build.sh)"
VERSION_PROBE14_BINARY="$REPO_DIR/build/verprb14.dll"
[ -f "$VERSION_PROBE14_BINARY" ] || fail "missing $VERSION_PROBE14_BINARY (run build/build.sh)"
VERSION_PROBE11_BINARY="$REPO_DIR/build/verprb11.dll"
[ -f "$VERSION_PROBE11_BINARY" ] || fail "missing $VERSION_PROBE11_BINARY (run build/build.sh)"
VERSION_PROBED3_BINARY="$REPO_DIR/build/verprbd3.dll"
[ -f "$VERSION_PROBED3_BINARY" ] || fail "missing $VERSION_PROBED3_BINARY (run build/build.sh)"
VERSION_PROBEXS_BINARY="$REPO_DIR/build/verprbxs.dll"
[ -f "$VERSION_PROBEXS_BINARY" ] || fail "missing $VERSION_PROBEXS_BINARY (run build/build.sh)"
VERSION_PROBEI6_BINARY="$REPO_DIR/build/verprbi6.dll"
[ -f "$VERSION_PROBEI6_BINARY" ] || fail "missing $VERSION_PROBEI6_BINARY (run build/build.sh)"
MINIDUMP_TEST_BINARY="$REPO_DIR/build/minidumptest.exe"
[ -f "$MINIDUMP_TEST_BINARY" ] || fail "missing $MINIDUMP_TEST_BINARY (run build/build.sh)"
XP_DBGHELP_REFERENCE="${EXW_XP_DBGHELP:-/tmp/claude-0/xpdbghelp/DBGHELP.DLL}"
if [ "$STAGE_TRACE_EXADVAPI" = 1 ]; then
    TRACE_EXADVAPI_BINARY="${EXW_TRACE_EXADVAPI:-$REPO_DIR/build/ExAdvapi-trace.dll}"
    [ -f "$TRACE_EXADVAPI_BINARY" ] || fail "--trace-exadvapi: missing $TRACE_EXADVAPI_BINARY"
fi
for tool in sfdisk mkfs.vfat mcopy mmd mdir mdel mdeltree; do
    command -v "$tool" >/dev/null || fail "required host tool not found: $tool"
done

if [ -n "$REFRESH_BASE_IMAGE" ]; then
    #--- 1+2 (refresh). a sparse copy of the earlier run's data disk; what the
    #    test owns on it is replaced below, the installed Office is kept -------
    if [ "$REFRESH_IN_PLACE" = 1 ]; then
        echo "== refreshing $OUTPUT_IMAGE in place (a copy of $REFRESH_BASE_IMAGE) =="
    else
        echo "== copying $REFRESH_BASE_IMAGE -> $OUTPUT_IMAGE (sparse) =="
        rm -f "$OUTPUT_IMAGE"
        cp --sparse=always "$REFRESH_BASE_IMAGE" "$OUTPUT_IMAGE"
    fi
    for test_owned_folder in ExWrapperSetup LOGS; do
        mdeltree -i "$FAT_TARGET" "::/$test_owned_folder" >/dev/null 2>&1 || true
    done
    # a trace overlay an earlier diagnostic run staged must not leak into this
    # one (it is staged again below only with --trace-exadvapi)
    mdel -i "$FAT_TARGET" "::/EXADVAES.DLL" >/dev/null 2>&1 || true
else
    #--- 1. sparse raw image + MBR with one FAT32-LBA partition ------------
    echo "== creating ${IMAGE_SIZE_GIB} GiB sparse image $OUTPUT_IMAGE =="
    rm -f "$OUTPUT_IMAGE"
    truncate -s "${IMAGE_SIZE_GIB}G" "$OUTPUT_IMAGE"
    sfdisk --quiet "$OUTPUT_IMAGE" <<EOF
label: dos
label-id: $DISK_SIGNATURE
start=$PARTITION_START_SECTOR, type=c
EOF

    #--- 2. FAT32 file system inside the partition -------------------------
    # --offset places the file system at the partition; -h records the same
    # value as "hidden sectors" in the boot sector, which Windows uses to
    # locate it.
    echo "== formatting FAT32 (label EXWDATA) =="
    mkfs.vfat -F 32 -n EXWDATA --offset="$PARTITION_START_SECTOR" -h "$PARTITION_START_SECTOR" \
              "$OUTPUT_IMAGE" >/dev/null
fi

#--- 3. content -------------------------------------------------------------
# copy_text_crlf SOURCE NAME -- copy a text file to the disk root with CRLF endings.
STAGING_DIR="$(mktemp -d)"
trap 'rm -rf "$STAGING_DIR"' EXIT
copy_text_crlf() {
    local source_file="$1" disk_name="$2"
    sed 's/\r*$/\r/' "$source_file" > "$STAGING_DIR/$disk_name"
    mcopy -o -i "$FAT_TARGET" "$STAGING_DIR/$disk_name" "::/$disk_name"
}

echo "== installer package -> \\ExWrapperSetup =="
mcopy -s -i "$FAT_TARGET" "$PACKAGE_DIR" "::/ExWrapperSetup"

if [ -z "$REFRESH_BASE_IMAGE" ]; then
    echo "== Office source -> \\OFF (this takes a minute) =="
    mcopy -s -i "$FAT_TARGET" "$OFFICE_SOURCE_DIR" "::/OFF"
fi

echo "== test batches and helpers -> disk root =="
DIAGNOSTICS_DIR="$REPO_DIR/diagnostics"
copy_text_crlf "$DIAGNOSTICS_DIR/GINST.src.bat"    GINST.BAT
copy_text_crlf "$DIAGNOSTICS_DIR/GOFFAES3.src.bat" GOFFAES3.BAT
copy_text_crlf "$DIAGNOSTICS_DIR/OFFCHECK.src.bat" OFFCHECK.BAT
copy_text_crlf "$DIAGNOSTICS_DIR/CLEANUP.BAT"      CLEANUP.BAT
copy_text_crlf "$DIAGNOSTICS_DIR/EVTDUMP.crlf.vbs" EVTDUMP.VBS
copy_text_crlf "$DIAGNOSTICS_DIR/OFFDOC.src.vbs"   OFFDOC.VBS
copy_text_crlf "$REPO_DIR/test/msxmltest.vbs"      MSXMLT.VBS
copy_text_crlf "$REPO_DIR/test/xpwmicommandtest.vbs" XPWMICMD.VBS
copy_text_crlf "$DIAGNOSTICS_DIR/MSILOG.reg"       MSILOG.REG
copy_text_crlf "$DIAGNOSTICS_DIR/USERENV.crlf.reg" USERENV.REG
mcopy -o -i "$FAT_TARGET" "$AESTEST_BINARY"                  "::/AESTEST.EXE"
mcopy -o -i "$FAT_TARGET" "$OFFSMOKE_BINARY"                 "::/OFFSMOKE.EXE"
mcopy -o -i "$FAT_TARGET" "$FILECOPY_BINARY"                 "::/FILECOPY.EXE"
mcopy -o -i "$FAT_TARGET" "$CRYPT32_TEST_BINARY"             "::/CRYPT32T.EXE"
mcopy -o -i "$FAT_TARGET" "$FAULTREP_TEST_BINARY"            "::/FAULTRPT.EXE"
mcopy -o -i "$FAT_TARGET" "$NLSINVARIANT_TEST_BINARY"        "::/NLSINVT.EXE"
mcopy -o -i "$FAT_TARGET" "$OLEI8_BINARY"                    "::/OLEI8.EXE"
mdel -i "$FAT_TARGET" "::/XPOLEAUT.DLL" >/dev/null 2>&1 || true
mdel -i "$FAT_TARGET" "::/OLEI8RPT.TXT" >/dev/null 2>&1 || true
if [ -f "$XP_OLEAUT32_REFERENCE" ]; then
    echo "   test lab: staging XPOLEAUT.DLL (Windows XP's oleaut32, the comparison reference)"
    mcopy -o -i "$FAT_TARGET" "$XP_OLEAUT32_REFERENCE"       "::/XPOLEAUT.DLL"
fi
mcopy -o -i "$FAT_TARGET" "$IPHLPAPI_TEST_BINARY"            "::/IPHLPT.EXE"
mcopy -o -i "$FAT_TARGET" "$CONNECTEX_TEST_BINARY"           "::/CONNEXT.EXE"
mcopy -o -i "$FAT_TARGET" "$TCPTABLE_TEST_BINARY"            "::/TCPTABT.EXE"
mcopy -o -i "$FAT_TARGET" "$ADAPTERS_TEST_BINARY"            "::/ADAPTADR.EXE"
mcopy -o -i "$FAT_TARGET" "$ADDRINFO_TEST_BINARY"            "::/ADDRINFT.EXE"
mcopy -o -i "$FAT_TARGET" "$LOOKUPS_TEST_BINARY"             "::/XPLOOKT.EXE"
mcopy -o -i "$FAT_TARGET" "$WMIFLAGS_TEST_BINARY"            "::/WMIFLAGT.EXE"
mcopy -o -i "$FAT_TARGET" "$JOBCLOSE_TEST_BINARY"            "::/JOBCLOSE.EXE"
mcopy -o -i "$FAT_TARGET" "$CERTSHA2_TEST_BINARY"            "::/CERTSHA2.EXE"
mcopy -o -i "$FAT_TARGET" "$NLA_TEST_BINARY"                 "::/NLATEST.EXE"
mcopy -o -i "$FAT_TARGET" "$DROPSHADOW_TEST_BINARY"          "::/DROPSHAD.EXE"
mcopy -o -i "$FAT_TARGET" "$ALPHA_ICON_TEST_BINARY"          "::/ALPHAICO.EXE"
mcopy -o -i "$FAT_TARGET" "$SHELL_ATTRIBUTES_TEST_BINARY"    "::/SHATTR.EXE"
mcopy -o -i "$FAT_TARGET" "$COMMON_CONTROLS_6_TEST_BINARY"   "::/CC6TEST.EXE"
mcopy -o -i "$FAT_TARGET" "$COMMON_CONTROLS_5_TEST_BINARY"   "::/CC5TEST.EXE"
mcopy -o -i "$FAT_TARGET" "$VERSIONED_CLASS_TEST_BINARY"     "::/VCLSTEST.EXE"
mcopy -o -i "$FAT_TARGET" "$VERSIONED_CLASS_MIXED_TEST_BINARY" "::/VCLSMIX.EXE"
mcopy -o -i "$FAT_TARGET" "$VERSIONED_CLASS_TEST_DLL"          "::/VCLSDLL.DLL"
mcopy -o -i "$FAT_TARGET" "$VERSIONED_CLASS_LAZY_TEST_BINARY"  "::/VCLSLAZY.EXE"
mcopy -o -i "$FAT_TARGET" "$PROCESS_END_TEST_BINARY"         "::/PENDTEST.EXE"
mcopy -o -i "$FAT_TARGET" "$PROCESS_END_TEST_DLL"            "::/PENDTEST.DLL"
mcopy -o -i "$FAT_TARGET" "$IMAGE_LIST_TEST_BINARY"          "::/IMGLTEST.EXE"
mcopy -o -i "$FAT_TARGET" "$INF_REGISTER_TEST_BINARY"        "::/INFREGT.EXE"
mcopy -o -i "$FAT_TARGET" "$INF_REGISTER_TEST_DLL"           "::/INFREGT.DLL"
mcopy -o -i "$FAT_TARGET" "$DRIVER_POLICY_TEST_BINARY"       "::/DRVPOLCY.EXE"
mcopy -o -i "$FAT_TARGET" "$SHELL_ITEMS_TEST_BINARY"         "::/SHITEMST.EXE"
mcopy -o -i "$FAT_TARGET" "$DELEGATE_FOLDER_TEST_BINARY"     "::/DELGFLD.EXE"
mcopy -o -i "$FAT_TARGET" "$DELEGATE_FOLDER_TEST_DLL"        "::/DELGFLD.DLL"
mcopy -o -i "$FAT_TARGET" "$KNOWN_DLL_RULE_TEST_BINARY"      "::/KDLLTEST.EXE"
mcopy -o -i "$FAT_TARGET" "$MEDIA_FORMAT_TEST_BINARY"        "::/WMFTEST.EXE"
mcopy -o -i "$FAT_TARGET" "$INK_TEST_BINARY"                 "::/INKTEST.EXE"
mcopy -o -i "$FAT_TARGET" "$XP_PROGRAMS_TEST_BINARY"         "::/XPPROGT.EXE"
mcopy -o -i "$FAT_TARGET" "$MANY_PROGRAMS_TEST_BINARY"       "::/MANYAPPS.EXE"
mcopy -o -i "$FAT_TARGET" "$COMPOSITED_TEST_BINARY"          "::/COMPOSIT.EXE"
mcopy -o -i "$FAT_TARGET" "$SUSPEND_TEST_BINARY"             "::/SUSPPROC.EXE"
mcopy -o -i "$FAT_TARGET" "$FAST_CALL_TEST_BINARY"           "::/FASTCALL.EXE"
mcopy -o -i "$FAT_TARGET" "$PROCESSOR_FEATURE_TEST_BINARY"   "::/PROCFEAT.EXE"
mcopy -o -i "$FAT_TARGET" "$WAIT_ALL_TEST_BINARY"            "::/WAITALLT.EXE"
mcopy -o -i "$FAT_TARGET" "$EXTENDED_PROCESS_TEST_BINARY"    "::/EXTPROC.EXE"
mcopy -o -i "$FAT_TARGET" "$EXTENDED_HANDLE_TEST_BINARY"     "::/HANDLEX.EXE"
mcopy -o -i "$FAT_TARGET" "$PROCESS_NAME_TEST_BINARY"        "::/PNAMES.EXE"
mcopy -o -i "$FAT_TARGET" "$PROCESS_IMAGE_TEST_BINARY"       "::/PIMAGE.EXE"
mcopy -o -i "$FAT_TARGET" "$STACK_TRACE_TEST_BINARY"         "::/STACKBT.EXE"
mcopy -o -i "$FAT_TARGET" "$SID_STRING_TEST_BINARY"          "::/SIDSTR.EXE"
mcopy -o -i "$FAT_TARGET" "$IMAGE_BASE_TEST_BINARY"          "::/IMGBASE.EXE"
mcopy -o -i "$FAT_TARGET" "$NO_IMPORT_TEST_BINARY"           "::/NOIMPORT.EXE"
mcopy -o -i "$FAT_TARGET" "$FIBER_TEST_BINARY"               "::/FIBERS.EXE"
mcopy -o -i "$FAT_TARGET" "$ATTACH_CONSOLE_TEST_BINARY"      "::/ATTACHC.EXE"
mcopy -o -i "$FAT_TARGET" "$LAYER_TEST_BINARY"               "::/LAYERINH.EXE"
mcopy -o -i "$FAT_TARGET" "$LAYER_CONSOLE_TEST_BINARY"       "::/LAYERCON.EXE"
mcopy -o -i "$FAT_TARGET" "$WTS_SESSION_TEST_BINARY"         "::/WTSSESS.EXE"
mcopy -o -i "$FAT_TARGET" "$SESSION_CHANGE_TEST_BINARY"      "::/SVCSESS.EXE"
mcopy -o -i "$FAT_TARGET" "$POWER_BUTTON_TEST_BINARY"        "::/PWRBTN.EXE"
mcopy -o -i "$FAT_TARGET" "$RAWINPUT_TEST_BINARY"            "::/RAWINPT.EXE"
mcopy -o -i "$FAT_TARGET" "$RAWPOINTER_TEST_BINARY"          "::/RAWPTR.EXE"
mcopy -o -i "$FAT_TARGET" "$IDE_SEARCH_TEST_BINARY"          "::/IDESRCHT.EXE"
mcopy -o -i "$FAT_TARGET" "$SERVICE_JOIN_TEST_BINARY"        "::/SVCJOIN.EXE"
mcopy -o -i "$FAT_TARGET" "$CREDUI_TEST_BINARY"              "::/CREDUIT.EXE"
mcopy -o -i "$FAT_TARGET" "$STGOPTIONS_TEST_BINARY"          "::/STGOPTT.EXE"
mcopy -o -i "$FAT_TARGET" "$XPNAMES_TEST_BINARY"             "::/XPNAMEST.EXE"
mcopy -o -i "$FAT_TARGET" "$XPEXPORTS_TEST_BINARY"           "::/XPEXPT.EXE"
mcopy -o -i "$FAT_TARGET" "$XP_KERNEL32_TEST_BINARY"         "::/XPK32T.EXE"
mcopy -o -i "$FAT_TARGET" "$XP_EXPORTS2_TEST_BINARY"         "::/XPEXP2T.EXE"
mcopy -o -i "$FAT_TARGET" "$XP_LOCALIZED_NAME_TEST_BINARY"   "::/XPLOCNT.EXE"
mcopy -o -i "$FAT_TARGET" "$VISTA_EH_TEST_BINARY"            "::/VISTAEHT.EXE"
mcopy -o -i "$FAT_TARGET" "$XP_MSVCRT3_TEST_BINARY"          "::/XPMSV3T.EXE"
mcopy -o -i "$FAT_TARGET" "$XP_NTDLL3_TEST_BINARY"           "::/XPNTD3T.EXE"
mcopy -o -i "$FAT_TARGET" "$TRACE_GUIDS_TEST_BINARY"         "::/TRACEGT.EXE"
mcopy -o -i "$FAT_TARGET" "$XP_SETUPAPI_TEST_BINARY"         "::/XPSETUPT.EXE"
mcopy -o -i "$FAT_TARGET" "$CATALOG_REMOVE_TEST_BINARY"      "::/CATRMT.EXE"
mcopy -o -i "$FAT_TARGET" "$RPC_UNREGISTER_TEST_BINARY"      "::/RPCUNRT.EXE"
mcopy -o -i "$FAT_TARGET" "$RPC_CALLER_TEST_BINARY"          "::/RPCCALLR.EXE"
mcopy -o -i "$FAT_TARGET" "$LOGON_USER_EX_TEST_BINARY"       "::/LOGONEXT.EXE"
mcopy -o -i "$FAT_TARGET" "$KERNEL_VERSION_TEST_BINARY"      "::/KRNLVER.EXE"
mcopy -o -i "$FAT_TARGET" "$MSI_UI_TEST_BINARY"              "::/MSIUI.EXE"
mcopy -o -i "$FAT_TARGET" "$MSI_UI_TEST_PACKAGE1"            "::/MSIUI1.MSI"
mcopy -o -i "$FAT_TARGET" "$MSI_UI_TEST_PACKAGE2"            "::/MSIUI2.MSI"
mcopy -o -i "$FAT_TARGET" "$MSI_UI_TEST_PACKAGE3"            "::/MSIUI3.MSI"
mcopy -o -i "$FAT_TARGET" "$PACKAGE_VERSION_TEST_BINARY"     "::/PKGVER.EXE"
for package in $PACKAGE_VERSION_TEST_PACKAGES; do
    mcopy -o -i "$FAT_TARGET" "$REPO_DIR/build/$package.msi" "::/$(echo "$package" | tr a-z A-Z).MSI"
done
mcopy -o -i "$FAT_TARGET" "$NEWER_NT_TEST_BINARY"            "::/NEWERNT.EXE"
mcopy -o -i "$FAT_TARGET" "$NEWER_NT_CONSOLE_BINARY"         "::/NEWERNTC.EXE"
mcopy -o -i "$FAT_TARGET" "$PRINT_DRIVER_TEST_BINARY"        "::/PRNDRV.EXE"
mcopy -o -i "$FAT_TARGET" "$SSE2_MATH_TEST_BINARY"           "::/SSE2MATH.EXE"
mcopy -o -i "$FAT_TARGET" "$ACCOUNT_NAME_TEST_BINARY"        "::/ACCTNAME.EXE"
mcopy -o -i "$FAT_TARGET" "$SERVICE_ACCOUNT_TEST_BINARY"     "::/SVCACCT.EXE"
mcopy -o -i "$FAT_TARGET" "$FILE_TRUST_TEST_BINARY"          "::/FILETRST.EXE"
mcopy -o -i "$FAT_TARGET" "$SAFER_TOKEN_TEST_BINARY"         "::/SAFERTOK.EXE"
mcopy -o -i "$FAT_TARGET" "$SERVICE_PROFILE_TEST_BINARY"     "::/SVCPROFT.EXE"
mcopy -o -i "$FAT_TARGET" "$KASPERSKY_USER_TEST_BINARY"      "::/KAVUTEST.EXE"
mcopy -o -i "$FAT_TARGET" "$SYSTEM_PARAMETERS_TEST_BINARY"   "::/SYSPARAM.EXE"
mcopy -o -i "$FAT_TARGET" "$TEXT_SERVICES_TEST_BINARY"       "::/TSFTEST.EXE"
mcopy -o -i "$FAT_TARGET" "$XP_KERNEL_EXPORTS_TEST_BINARY"   "::/XPKTEST.EXE"
mcopy -o -i "$FAT_TARGET" "$XP_KERNEL_EXPORTS_TEST_DRIVER"   "::/XPKTEST.SYS"
mcopy -o -i "$FAT_TARGET" "$XP_KERNEL_EXPORTS_TEST_DRIVER2"  "::/XPKTST2.SYS"
mcopy -o -i "$FAT_TARGET" "$XP_KERNEL_EXPORTS_TEST_DRIVER3"  "::/XPKTST3.SYS"
mcopy -o -i "$FAT_TARGET" "$XP_WMI_PROVIDER_TEST_BINARY"     "::/XPWMIT.EXE"
mcopy -o -i "$FAT_TARGET" "$XP_WMI_PROVIDER_TEST_DRIVER"     "::/XPWMIP.SYS"
mcopy -o -i "$FAT_TARGET" "$XP_TRACE_TEST_BINARY"            "::/XPTRACE.EXE"
mcopy -o -i "$FAT_TARGET" "$XP_TRACE_TEST_DRIVER"            "::/XPTRACE.SYS"
mcopy -o -i "$FAT_TARGET" "$XP_CODES_TEST_BINARY"            "::/XPCODES.EXE"
mcopy -o -i "$FAT_TARGET" "$XP_WMI_CLASSES_TEST_BINARY"      "::/XPWMIC.EXE"
mcopy -o -i "$FAT_TARGET" "$XP_WMI_FAILING_PROVIDER"         "::/XPWMICF.DLL"
mcopy -o -i "$FAT_TARGET" "$XP_WMI_SCRIPT_TEST"              "::/XPWMIS.VBS"
mcopy -o -i "$FAT_TARGET" "$XP_PNP_TEST_BINARY"              "::/XPPNPT.EXE"
mcopy -o -i "$FAT_TARGET" "$XP_PNP_TEST_DRIVER"              "::/XPPNPP.SYS"
mcopy -o -i "$FAT_TARGET" "$XP_PNP_TEST_W2K_DRIVER"          "::/XPPNP0.SYS"
mcopy -o -i "$FAT_TARGET" "$XP_DRIVER_SETTINGS_TEST_BINARY"  "::/XPDRVST.EXE"
mcopy -o -i "$FAT_TARGET" "$XP_DRIVER_SETTINGS_TEST_DRIVER"  "::/XPDRVSP.SYS"
mcopy -o -i "$FAT_TARGET" "$XP_HID_PRESENCE_TEST_BINARY"     "::/XPHIDT.EXE"
mcopy -o -i "$FAT_TARGET" "$XP_HID_PRESENCE_TEST_DRIVER"     "::/XPHIDP.SYS"
mcopy -o -i "$FAT_TARGET" "$DEVICE_RESTART_TEST_BINARY"      "::/DEVREST.EXE"
mcopy -o -i "$FAT_TARGET" "$DEVICE_RESTART_TEST_DRIVER"      "::/DEVREST.SYS"
mcopy -o -i "$FAT_TARGET" "$DRIVER_MODELS_TEST_BINARY"       "::/DRVMODEL.EXE"
mcopy -o -i "$FAT_TARGET" "$USB_DESCRIPTORS_TEST_BINARY"     "::/MSDESC.EXE"
copy_text_crlf "$REPO_DIR/test/usbmsdescriptorstest.inf"        MSDESC.INF
copy_text_crlf "$REPO_DIR/test/usbmsdescriptorstest_names.inf"  MSDESCN.INF
mcopy -o -i "$FAT_TARGET" "$SDDL_TEXT_TEST_BINARY"           "::/SDDLTXT.EXE"
mcopy -o -i "$FAT_TARGET" "$SERVICE_HOST_TEST_BINARY"        "::/SVCHTEST.EXE"
mcopy -o -i "$FAT_TARGET" "$USER_NAME_TEST_BINARY"           "::/USERNAME.EXE"
mcopy -o -i "$FAT_TARGET" "$MODULE_REFERENCE_TEST_BINARY"    "::/MODREF.EXE"
mcopy -o -i "$FAT_TARGET" "$HIVE_UNLOAD_TEST_BINARY"        "::/HIVEUNL.EXE"
mcopy -o -i "$FAT_TARGET" "$SHORT_NAME_TEST_BINARY"         "::/SHORTNAM.EXE"
mcopy -o -i "$FAT_TARGET" "$XP_BASE_FUNCTIONS_TEST_BINARY"  "::/XPBASEFN.EXE"
mcopy -o -i "$FAT_TARGET" "$XP_BASE_FUNCTIONS_DLL_TEST_BINARY" "::/CALLOUT.DLL"
mcopy -o -i "$FAT_TARGET" "$IDLE_TASK_TEST_BINARY"          "::/IDLETASK.EXE"
mcopy -o -i "$FAT_TARGET" "$XP_CREDENTIAL_TEST_BINARY"      "::/XPCRED.EXE"
mcopy -o -i "$FAT_TARGET" "$SAFER_POLICY_TEST_BINARY"       "::/SAFERPOL.EXE"
mcopy -o -i "$FAT_TARGET" "$DNS_CONFIGURATION_TEST_BINARY"  "::/DNSCONF.EXE"
mcopy -o -i "$FAT_TARGET" "$AUTOPLAY_TEST_BINARY"           "::/AUTOPLAY.EXE"
mcopy -o -i "$FAT_TARGET" "$CONSOLE_NOTIFICATION_TEST_BINARY" "::/CONSNOTE.EXE"
mcopy -o -i "$FAT_TARGET" "$SERVICE_HOST_TEST_XP_SERVICE"    "::/SVCHTST1.DLL"
mcopy -o -i "$FAT_TARGET" "$SERVICE_HOST_TEST_W2K_SERVICE"   "::/SVCHTST2.DLL"
mcopy -o -i "$FAT_TARGET" "$XP_DUALVIEW_TEST_BINARY"         "::/XPDVT.EXE"
mcopy -o -i "$FAT_TARGET" "$XP_DUALVIEW_TEST_MINIPORT"       "::/XPDVP.SYS"
mcopy -o -i "$FAT_TARGET" "$XP_DUALVIEW_TEST_DISPLAY_DRIVER" "::/XPDVD.DLL"
mcopy -o -i "$FAT_TARGET" "$HTTP_API_TEST_BINARY"            "::/HTTPAPIT.EXE"
mcopy -o -i "$FAT_TARGET" "$DEVMODE_TEST_BINARY"             "::/DEVMODET.EXE"
mcopy -o -i "$FAT_TARGET" "$ADSSD_TEST_BINARY"               "::/ADSSDT.EXE"
mcopy -o -i "$FAT_TARGET" "$UXTHEME_TEST_BINARY"             "::/UXTHEMET.EXE"
mcopy -o -i "$FAT_TARGET" "$UXTHEME_TEST_THEME"              "::/UXTTHEME.MSS"
mcopy -o -i "$FAT_TARGET" "$D3D9_TEST_BINARY"                "::/D3D9TEST.EXE"
mcopy -o -i "$FAT_TARGET" "$VERSION_TEST_BINARY"             "::/VERSIONT.EXE"
mcopy -o -i "$FAT_TARGET" "$VERSION_PROBE14_BINARY"          "::/VERPRB14.DLL"
mcopy -o -i "$FAT_TARGET" "$VERSION_PROBE11_BINARY"          "::/VERPRB11.DLL"
mcopy -o -i "$FAT_TARGET" "$VERSION_PROBED3_BINARY"          "::/VERPRBD3.DLL"
mcopy -o -i "$FAT_TARGET" "$VERSION_PROBEXS_BINARY"          "::/VERPRBXS.DLL"
mcopy -o -i "$FAT_TARGET" "$VERSION_PROBEI6_BINARY"          "::/VERPRBI6.DLL"
mcopy -o -i "$FAT_TARGET" "$MINIDUMP_TEST_BINARY"            "::/MDUMPT.EXE"
mdel -i "$FAT_TARGET" "::/XPDBGHL.DLL" >/dev/null 2>&1 || true
mdeltree -i "$FAT_TARGET" "::/MDUMPS" >/dev/null 2>&1 || true
if [ -f "$XP_DBGHELP_REFERENCE" ]; then
    echo "   test lab: staging XPDBGHL.DLL (Windows XP's dbghelp, the minidump reference)"
    mcopy -o -i "$FAT_TARGET" "$XP_DBGHELP_REFERENCE"        "::/XPDBGHL.DLL"
fi
# MSXML comes with the installer: the copies earlier disks carried would hide it when it does not
mdeltree -i "$FAT_TARGET" "::/XPMSXML3" >/dev/null 2>&1 || true
mdel -i "$FAT_TARGET" "::/MSXML6.DLL" "::/MSXML6R.DLL" >/dev/null 2>&1 || true
if [ "$STAGE_TRACE_EXADVAPI" = 1 ]; then
    echo "   DIAGNOSTIC run: staging EXADVAES.DLL (trace ExAdvapi overlay)"
    mcopy -o -i "$FAT_TARGET" "$TRACE_EXADVAPI_BINARY" "::/EXADVAES.DLL"
fi
mmd -i "$FAT_TARGET" "::/LOGS"

#--- 4. verify what landed ---------------------------------------------------
echo "== disk root =="
mdir -i "$FAT_TARGET" "::/" | grep -vE '^\s*$'
staged_module_count=$(mdir -b -i "$FAT_TARGET" "::/ExWrapperSetup/modules" | grep -ci '\.dll$' || true)
source_module_count=$(ls "$PACKAGE_DIR/modules"/*.dll | wc -l)
[ "$staged_module_count" = "$source_module_count" ] \
    || fail "module count mismatch on disk: $staged_module_count staged vs $source_module_count in package"
if [ -n "$REFRESH_BASE_IMAGE" ]; then
    echo "== data disk ready: $OUTPUT_IMAGE ($staged_module_count modules, test batches; the rest kept from $(basename "$REFRESH_BASE_IMAGE")) =="
else
    echo "== data disk ready: $OUTPUT_IMAGE ($staged_module_count modules, Office source, test batches) =="
fi
