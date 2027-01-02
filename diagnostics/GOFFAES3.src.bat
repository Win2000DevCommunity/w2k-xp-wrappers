@echo off
rem ===========================================================================
rem GOFFAES3.BAT -- phase B of the installer-based test run (started once by
rem RunOnce after GINST.BAT's installer restart). On a machine that now runs
rem the CURRENT ExWrapper release exactly as the installer laid it down:
rem
rem   1. verify byte-for-byte that the installer deployed the current modules
rem      (system32, and the COM servers in system32\wbem), tools, Windows XP's
rem      own system32 files, augmented system DLLs and Windows Installer 4.5
rem      binaries -- the last two after the restart, i.e. as Windows File
rem      Protection left them -- and that no diagnostic module of an earlier
rem      release is left;
rem   2. clean every Office/SPP artifact of earlier attempts (CLEANUP.BAT);
rem   3. DIAGNOSTIC OVERLAY, test runs only: swap in the trace build of
rem      ExAdvapi (EXADVAES.DLL), which logs the PROV_RSA_AES provider's events
rem      and every refused CryptoAPI request to COM1; then run the provider's
rem      on-target known-answer test;
rem   4. run the silent Office 2010 ProPlus install the documented way -- the
rem      INSTALLED spoof tools in %ProgramFiles%\ExWrapper (ExCompatCfg for
rem      the remembered per-program spoof, ExSpoof for the launch) -- with the
rem      Windows Installer logging policy set, and collect the Installer logs;
rem   5. collect the SPP, userenv and profile state on the data disk's LOGS
rem      folder (FAT32, readable offline);
rem   6. check the installed Office (OFFCHECK.BAT): Office's WMI provider and
rem      licensing state, every application's start-up, the WMI / Dr. Watson
rem      logs and the event logs.
rem
rem Mode (the argument GINST.BAT hands on, see there):
rem   (none)  a full run: every step above;
rem   CHECK   an upgrade run on a machine whose Office is already installed:
rem           steps 2 and 4 are skipped, so the existing installation is
rem           checked as the upgraded ExWrapper runs it.
rem Every path is derived at run time (%SystemRoot%, %SystemDrive%, %TEMP%,
rem %ProgramFiles%, %ALLUSERSPROFILE%, the drives holding the payload/source).
rem ===========================================================================
set MODE=%1
echo GAES3-START mode=%MODE% >COM1
set SRC=
for %%d in (C D E F G H) do if exist %%d:\OFF\setup.exe set SRC=%%d:
set PAYLOAD=
for %%d in (C D E F G H) do if exist %%d:\ExWrapperSetup\ExWrapperSetup.exe set PAYLOAD=%%d:\ExWrapperSetup
if "%SRC%"=="" echo GAES3-NO-SOURCE >COM1
if "%SRC%"=="" goto end
set LOGS=%SRC%\LOGS
if not exist %LOGS% mkdir %LOGS%
if not exist %LOGS%\MSI mkdir %LOGS%\MSI
set EXW=%ProgramFiles%\ExWrapper

rem --- the automatic logon was for this one restart only: switch it off ---
set DISARM=%TEMP%\GAES3DIS.REG
echo REGEDIT4> "%DISARM%"
echo.>> "%DISARM%"
echo [HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon]>> "%DISARM%"
echo "AutoAdminLogon"="0">> "%DISARM%"
regedit /s "%DISARM%"

rem --- 1. the installer's work, verified byte-for-byte against its media ---
if "%PAYLOAD%"=="" echo GAES3-NO-PAYLOAD-TO-VERIFY >COM1
if "%PAYLOAD%"=="" goto verified
rem     (FOR over a relative wildcard yields bare file names, so no ~ modifiers
rem      are needed -- they misbehave on Windows 2000 cmd with long names)
pushd %PAYLOAD%\modules
for %%F in (*.dll) do (fc /b "%%F" "%SystemRoot%\system32\%%F" >nul 2>&1 || echo GAES3-MODULE-DIFFERS %%F >COM1)
popd
pushd %PAYLOAD%\wbem
for %%F in (*.dll) do (fc /b "%%F" "%SystemRoot%\system32\wbem\%%F" >nul 2>&1 || echo GAES3-WBEM-DIFFERS %%F >COM1)
popd
pushd %PAYLOAD%\tools
for %%F in (*.exe) do (fc /b "%%F" "%EXW%\%%F" >nul 2>&1 || echo GAES3-TOOL-DIFFERS %%F >COM1)
popd
rem     the system DLLs (winspool.drv among them) the installer augmented on THIS machine (from the
rem     package's recipe): system32 must hold exactly the copies it staged in
rem     %EXW%\sysaug -- after the restart, so Windows File Protection accepted
rem     them (a reverted file differs); and how many there are
set SYSAUGN=0
if not exist "%EXW%\sysaug\*.DLL" echo GAES3-NO-SYSAUG-COPIES >COM1
if exist "%EXW%\sysaug\*.DLL" pushd "%EXW%\sysaug"
if exist "%EXW%\sysaug\*.DLL" for %%F in (*.DLL *.DRV) do (set /a SYSAUGN+=1 >nul & fc /b "%%F" "%SystemRoot%\system32\%%F" >nul 2>&1 || echo GAES3-SYSDLL-DIFFERS %%F >COM1)
if exist "%EXW%\sysaug\*.DLL" popd
echo GAES3-SYSAUG-COUNT %SYSAUGN% >COM1
copy /y "%EXW%\wfptrust.log" %LOGS%\WFPTRUST.LOG >nul 2>&1
rem     the installer's own record, ExWrapperSetup.log in the Windows folder
rem     (UTF-16; "type" turns it into text): its last run's header and summary
if not exist "%SystemRoot%\ExWrapperSetup.log" echo GAES3-SETUPLOG missing >COM1
if exist "%SystemRoot%\ExWrapperSetup.log" type "%SystemRoot%\ExWrapperSetup.log" > %LOGS%\SETUPLOG.TXT
if exist "%SystemRoot%\ExWrapperSetup.log" for /f "delims=" %%L in ('find /c "ExWrapper setup: install," ^< %LOGS%\SETUPLOG.TXT') do echo GAES3-SETUPLOG install-runs=%%L >COM1
pushd %PAYLOAD%\msi45
for %%F in (msi.dll msiexec.exe msihnd.dll msimsg.dll msisip.dll) do (fc /b "%%F" "%SystemRoot%\system32\%%F" >nul 2>&1 || echo GAES3-SYSDLL-DIFFERS %%F >COM1)
popd
rem     Windows XP's own system32 files (msvcp60.dll, faultrep.dll, dwwin.exe,
rem     dumprep.exe), when the payload carries them: the test machine has no
rem     other copy, so the installer's is expected
if exist %PAYLOAD%\xpsys\*.dll pushd %PAYLOAD%\xpsys
if exist %PAYLOAD%\xpsys\*.dll for %%F in (*.dll *.exe) do (fc /b "%%F" "%SystemRoot%\system32\%%F" >nul 2>&1 || echo GAES3-XPSYS-DIFFERS %%F >COM1)
if exist %PAYLOAD%\xpsys\*.dll popd
for %%F in (ExRpcrt4-diag.dll ExRpcrt4-trace.dll ExRpcrt4-gpa.dll ExCompat-trace.dll) do if exist "%SystemRoot%\system32\%%F" echo GAES3-STALE-DIAGNOSTIC %%F >COM1
echo GAES3-INSTALL-VERIFIED >COM1
:verified
net start > %LOGS%\SERVICES.TXT 2>&1
regedit /e %LOGS%\EXWREG.TXT "HKEY_LOCAL_MACHINE\SOFTWARE\ExWrapper"
regedit /e %LOGS%\SHAREDDLLS.TXT "HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows\CurrentVersion\SharedDLLs"

rem --- 2. (full run) clean Office/SPP state from earlier attempts; empty the
rem        Application and System event logs (a full Windows 2000 log silently
rem        drops new events, which would hide the run's own) ---
if /i "%MODE%"=="CHECK" goto overlay
call %SRC%\CLEANUP.BAT
cscript //nologo %SRC%\EVTDUMP.VBS /clear Application >nul 2>&1
cscript //nologo %SRC%\EVTDUMP.VBS /clear System >nul 2>&1

rem --- 3. diagnostic overlay (diagnostic runs only): the trace build of ExAdvapi
rem        is swapped in only when it is staged on the data disk (EXADVAES.DLL);
rem        an acceptance run leaves the installer's own ExAdvapi untouched ---
:overlay
if not exist %SRC%\EXADVAES.DLL echo GAES3-NO-OVERLAY-PURE-INSTALLER-BUILD >COM1
if not exist %SRC%\EXADVAES.DLL goto selftest
del %SystemRoot%\system32\ExAdvapi.release >nul 2>&1
ren %SystemRoot%\system32\ExAdvapi.dll ExAdvapi.release
if errorlevel 1 echo GAES3-RENAME-FAILED >COM1
copy /y %SRC%\EXADVAES.DLL %SystemRoot%\system32\ExAdvapi.dll >nul
if errorlevel 1 echo GAES3-COPY-FAILED >COM1
if exist %SystemRoot%\system32\ExAdvapi.dll echo GAES3-TRACE-OVERLAY >COM1
:selftest
%SRC%\AESTEST.EXE
echo GAES3-SELFTEST-RC=%errorlevel% >COM1
rem     Windows XP's CopyFileEx flags through the installed kernel32 (Office's
rem     document cache needs COPY_FILE_ALLOW_DECRYPTED_DESTINATION)
if exist %SRC%\FILECOPY.EXE %SRC%\FILECOPY.EXE
if exist %SRC%\FILECOPY.EXE echo GAES3-FILECOPY-RC=%errorlevel% >COM1
rem     Windows XP's crypt32 behaviour through the installed crypt32 (SharePoint
rem     Workspace protects its account with CryptProtectData and no description)
if exist %SRC%\CRYPT32T.EXE %SRC%\CRYPT32T.EXE
if exist %SRC%\CRYPT32T.EXE echo GAES3-CRYPT32-RC=%errorlevel% >COM1
rem     what Windows XP's error reporting (faultrep.dll, which Office's ink
rem     analysis imports) needs: ntdll's loader-lock functions and _vsnwprintf
rem     through the installed ntdll, faultrep.dll itself, its event sources
if exist %SRC%\FAULTRPT.EXE %SRC%\FAULTRPT.EXE
if exist %SRC%\FAULTRPT.EXE echo GAES3-FAULTREP-RC=%errorlevel% >COM1
rem     Windows XP's invariant locale (LOCALE_INVARIANT) through the installed
rem     kernel32 (-> ExNls): Office's licence client compares its licence type
rem     with it; every answer is checked against Windows XP SP3's
if exist %SRC%\NLSINVT.EXE %SRC%\NLSINVT.EXE
if exist %SRC%\NLSINVT.EXE echo GAES3-NLSINV-RC=%errorlevel% >COM1
rem     64-bit integer OLE Automation (VT_I8/VT_UI8) and SetOaNoCache through the
rem     installed oleaut32, compared with Windows XP's own DLL when the test lab
rem     staged it (report OLEI8RPT.TXT next to the program)
if exist %SRC%\OLEI8.EXE %SRC%\OLEI8.EXE
if exist %SRC%\OLEI8.EXE echo GAES3-OLEI8-RC=%errorlevel% >COM1
if exist %SRC%\OLEI8RPT.TXT copy /y %SRC%\OLEI8RPT.TXT %SRC%\LOGS\OLEI8RPT.TXT >nul
rem     Windows XP's GetBestInterfaceEx through the installed iphlpapi.dll
rem     (-> ExWsock), which Outlook's MAPI layer delay-imports
if exist %SRC%\IPHLPT.EXE %SRC%\IPHLPT.EXE
if exist %SRC%\IPHLPT.EXE echo GAES3-IPHLP-RC=%errorlevel% >COM1
rem     Windows XP's Winsock extension functions in the TCP/IP provider: the
rem     installed msafd.dll forwards WSPStartup to ExWsock, which adds
rem     ConnectEx, DisconnectEx and SO_UPDATE_CONNECT_CONTEXT (Steam's client
rem     stops at start-up without them); loopback connections through events
rem     and completion ports, refusals, the context update, DisconnectEx
if exist %SRC%\CONNEXT.EXE %SRC%\CONNEXT.EXE
if exist %SRC%\CONNEXT.EXE echo GAES3-CONNEX-RC=%errorlevel% >COM1
rem     Windows XP's TCP/UDP owner tables through the installed iphlpapi.dll
rem     (-> ExWsock): GetExtendedTcpTable (Steam's client imports it) and
rem     GetExtendedUdpTable in every class, which process owns each endpoint
rem     (this program's, a child process's, the System process's), the
rem     owner-module, AllocateAndGet and statistics functions
if exist %SRC%\TCPTABT.EXE %SRC%\TCPTABT.EXE
if exist %SRC%\TCPTABT.EXE echo GAES3-TCPTAB-RC=%errorlevel% >COM1
rem     Windows XP's GetAdaptersAddresses through the installed iphlpapi.dll
rem     (-> ExWsock): Steam's client asks it for the machine's addresses at
rem     start-up -- every adapter and the loopback interface, their addresses,
rem     multicast groups, DNS data and friendly names, Windows XP's packing
if exist %SRC%\ADAPTADR.EXE %SRC%\ADAPTADR.EXE
if exist %SRC%\ADAPTADR.EXE echo GAES3-ADAPTADDR-RC=%errorlevel% >COM1
rem     Windows XP's getaddrinfo / getnameinfo and their wide forms through
rem     the installed ws2_32.dll (-> ExWsock): Steam's client and every
rem     program written for Windows XP resolve names with them -- XP's
rem     argument checks and errors, numeric hosts, the services database,
rem     AI_CANONNAME, IPv6 literals, lookups through the name space providers
if exist %SRC%\ADDRINFT.EXE %SRC%\ADDRINFT.EXE
if exist %SRC%\ADDRINFT.EXE echo GAES3-ADDRINFO-RC=%errorlevel% >COM1
rem     the Windows XP functions Steam's client and its web helper look up at
rem     run time, through the installed ntdll, kernel32, hid, psapi and
rem     iphlpapi: the token-opening Ex services, ntdll's IP text routines, the
rem     DEP policy functions, hid.dll's report functions, GetPerformanceInfo,
rem     CancelIPChangeNotify
if exist %SRC%\XPLOOKT.EXE %SRC%\XPLOOKT.EXE
if exist %SRC%\XPLOOKT.EXE echo GAES3-XPLOOKUP-RC=%errorlevel% >COM1
rem     WMI's locator through COM (-> ExWbem around Windows 2000's
rem     wbemprox.dll): ROOT\CIMV2 with and without Windows XP's
rem     WBEM_FLAG_CONNECT_USE_MAX_WAIT, Steam's own BIOS read, the argument
rem     checks, the other flags against the system's own wbemprox.dll
if exist %SRC%\WMIFLAGT.EXE %SRC%\WMIFLAGT.EXE
if exist %SRC%\WMIFLAGT.EXE echo GAES3-WMIFLAG-RC=%errorlevel% >COM1
rem     Windows XP's JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE through the installed
rem     kernel32.dll (-> ExKernel, and the ExSvcHost service, which ends a
rem     job's processes when its last handle is closed): Chromium's sandbox
rem     (Steam's web helper) sets it on every sandboxed process's job
if exist %SRC%\JOBCLOSE.EXE %SRC%\JOBCLOSE.EXE
if exist %SRC%\JOBCLOSE.EXE echo GAES3-JOBCLOSE-RC=%errorlevel% >COM1
rem     Windows XP SP3's SHA-2 certificate signatures through the installed
rem     crypt32.dll (the algorithm entries the installer registers with
rem     crypt32, verified through advapi32 -> ExAdvapi's PROV_RSA_AES): the
rem     OID table, signatures, hashes, a chain and the SSL policy -- what
rem     Steam's browser asks crypt32 of every secure page's certificate
if exist %SRC%\CERTSHA2.EXE %SRC%\CERTSHA2.EXE
if exist %SRC%\CERTSHA2.EXE echo GAES3-CERTSHA2-RC=%errorlevel% >COM1
rem     Windows XP's Network Location Awareness name space (NS_NLA) through
rem     Winsock 2: the provider the installer registers (ExWsock),
rem     WSANSPIoctl and the lookup that stays on it after a notification
rem     (the installed ws2_32.dll -> ExWsock), the service in ExSvcHost --
rem     Steam's browser asks it whether there is a network; notifications,
rem     friendly names for all users and for the user
if exist %SRC%\NLATEST.EXE %SRC%\NLATEST.EXE
if exist %SRC%\NLATEST.EXE echo GAES3-NLATEST-RC=%errorlevel% >COM1
rem     Windows XP's class style CS_DROPSHADOW and its drop shadow through the
rem     installed user32.dll (-> ExUser): Google Chrome 49's menus register
rem     their class with it; registration, the bit read back, the shadow
rem     window's shape, pixels, position, Z order and life with its owner
if exist %SRC%\DROPSHAD.EXE %SRC%\DROPSHAD.EXE
if exist %SRC%\DROPSHAD.EXE echo GAES3-DROPSHAD-RC=%errorlevel% >COM1
rem     Windows XP's 32-bpp alpha icons and cursors through the installed
rem     user32.dll (-> ExUser): Adobe Photoshop CS4's tool cursors carry their
rem     shape in the alpha channel and an empty AND mask; drawn, read back
if exist %SRC%\ALPHAICO.EXE %SRC%\ALPHAICO.EXE
if exist %SRC%\ALPHAICO.EXE echo GAES3-ALPHAICO-RC=%errorlevel% >COM1
rem     Windows XP's SFGAO_STREAM through the installed shell32.dll (-> ExShell):
rem     a folder of the file system is not a stream (Adobe Bridge CS4)
if exist %SRC%\SHATTR.EXE %SRC%\SHATTR.EXE
if exist %SRC%\SHATTR.EXE echo GAES3-SHATTR-RC=%errorlevel% >COM1
rem     Windows XP's Common Controls 6.0 for a program whose manifest asks for
rem     it (ExKernel's Side-by-Side and the store's Common Controls 6.0):
rem     CC6TEST carries the manifest, CC5TEST is the same program without it
rem     (Adobe's ExtendScript Toolkit CS4 needs 6.0's tree view)
if exist %SRC%\CC6TEST.EXE %SRC%\CC6TEST.EXE
if exist %SRC%\CC6TEST.EXE echo GAES3-CC6TEST-RC=%errorlevel% >COM1
if exist %SRC%\CC5TEST.EXE %SRC%\CC5TEST.EXE
if exist %SRC%\CC5TEST.EXE echo GAES3-CC5TEST-RC=%errorlevel% >COM1
rem     Windows XP's versioned window classes (ExUser behind the installed
rem     user32.dll): VCLSTEST's manifest names Common Controls 6.0 (its classes
rem     under version-specific names, the plain names read back, FindWindow,
rem     dialogs); VCLSMIX starts with Windows' own comctl32.dll and loads 6.0
rem     under a context of its own -- both versions' controls in one process,
rem     Windows Explorer's situation with Internet Explorer 6's browseui.dll --,
rem     and reads the context the loader keeps for its DLL VCLSDLL.DLL (resource-2
rem     manifest, as Office 2010's mso.dll asks for its own); VCLSLAZY uses a
rem     6.0 class under its context before 6.0 is loaded (EXCEL.EXE's combo
rem     boxes at an automation start): once by window, once by dialog
if exist %SRC%\VCLSTEST.EXE %SRC%\VCLSTEST.EXE
if exist %SRC%\VCLSTEST.EXE echo GAES3-VCLSTEST-RC=%errorlevel% >COM1
if exist %SRC%\VCLSMIX.EXE %SRC%\VCLSMIX.EXE
if exist %SRC%\VCLSMIX.EXE echo GAES3-VCLSMIX-RC=%errorlevel% >COM1
if exist %SRC%\VCLSLAZY.EXE %SRC%\VCLSLAZY.EXE
if exist %SRC%\VCLSLAZY.EXE echo GAES3-VCLSLAZY-RC=%errorlevel% >COM1
if exist %SRC%\VCLSLAZY.EXE %SRC%\VCLSLAZY.EXE /dialog
if exist %SRC%\VCLSLAZY.EXE echo GAES3-VCLSLAZYDLG-RC=%errorlevel% >COM1
rem     A process ends although one of its threads held the lock its DLLs take
rem     in DLL_PROCESS_DETACH (ExCore)
if exist %SRC%\PENDTEST.EXE %SRC%\PENDTEST.EXE
if exist %SRC%\PENDTEST.EXE echo GAES3-PENDTEST-RC=%errorlevel% >COM1
rem     Image lists for both libraries of common controls (ExComctl): lists of
rem     Windows' own comctl32.dll in the functions and controls of Common
rem     Controls 6.0 -- a plug-in with a manifest in Windows Explorer
if exist %SRC%\IMGLTEST.EXE %SRC%\IMGLTEST.EXE
if exist %SRC%\IMGLTEST.EXE echo GAES3-IMGLTEST-RC=%errorlevel% >COM1
rem     The modules an INF section registers and unregisters, as Windows XP does
rem     it (ExSetup): one that fails does not end the section
if exist %SRC%\INFREGT.EXE %SRC%\INFREGT.EXE
if exist %SRC%\INFREGT.EXE echo GAES3-INFREGT-RC=%errorlevel% >COM1
rem     Packages signed for the Windows a setup program was given (ExTrust)
if exist %SRC%\DRVPOLCY.EXE %SRC%\DRVPOLCY.EXE
if exist %SRC%\DRVPOLCY.EXE echo GAES3-DRVPOLCY-RC=%errorlevel% >COM1
rem     shell32's 747, 748 and 750 (ExShell): the attributes of several items,
rem     and edit controls that take only what may be in a name
if exist %SRC%\SHITEMST.EXE %SRC%\SHITEMST.EXE
if exist %SRC%\SHITEMST.EXE echo GAES3-SHITEMST-RC=%errorlevel% >COM1
rem     Shell extensions whose items stand among those of My Computer, the
rem     desktop, My Network Places and the Control Panel (ExShell)
if exist %SRC%\DELGFLD.EXE %SRC%\DELGFLD.EXE
if exist %SRC%\DELGFLD.EXE echo GAES3-DELGFLD-RC=%errorlevel% >COM1
rem     Windows XP's rule that a process's activation contexts come before
rem     the Known DLLs (ExNtos.sys's NtOpenSection rule): KDLLTEST names a
rem     suspended copy of itself with the device request and checks what its
rem     \KnownDlls opens give (CC6TEST above covers ExKernel's own naming)
if exist %SRC%\KDLLTEST.EXE %SRC%\KDLLTEST.EXE
if exist %SRC%\KDLLTEST.EXE echo GAES3-KDLLTEST-RC=%errorlevel% >COM1
rem     the Windows Media Format runtime the installer set up from the XP
rem     media (wmfsdk.inf's files and registrations, Windows XP's DRM client
rem     in place of Windows 2000's): WMFTEST writes a clip with the Format
rem     SDK's writer and reads it back (After Effects CS4's Windows Media
rem     importer and Adobe Media Encoder's WMV exporter need the runtime)
if exist %SRC%\WMFTEST.EXE %SRC%\WMFTEST.EXE
if exist %SRC%\WMFTEST.EXE echo GAES3-WMFTEST-RC=%errorlevel% >COM1
rem     InkBall and the Tablet PC ink platform the installer set up from the
rem     Tablet PC Edition 2005 media (inkball.exe, the shortcut among the
rem     games; on this machine the ink platform is Office 2010's, which the
rem     installer leaves to it): INKTEST draws a stroke with the mouse on an
rem     InkCollector's window and reads it back as ink, the pen input server
rem     wisptis.exe started through COM as InkBall starts it
if exist %SRC%\INKTEST.EXE %SRC%\INKTEST.EXE
if exist %SRC%\INKTEST.EXE echo GAES3-INKTEST-RC=%errorlevel% >COM1
rem     MSConfig and the games of Windows XP the installer set up from the
rem     Windows XP SP3 media: XPPROGT checks the files, the names Start -> Run
rem     knows, the shortcuts and the registered client of the Internet games,
rem     then starts every program, looks at what it shows and closes it
if exist %SRC%\XPPROGT.EXE %SRC%\XPPROGT.EXE
if exist %SRC%\XPPROGT.EXE echo GAES3-XPPROGT-RC=%errorlevel% >COM1
rem     Every program of the Start menu at the same time, Office's among them:
rem     MANYAPPS starts them all at once, closes some, starts others and the
rem     same ones again, and closes them all; none may fail, hang or have to be
rem     ended, and what the kernel gave them has to come back
if exist %SRC%\MANYAPPS.EXE %SRC%\MANYAPPS.EXE /rounds 2 /dwell 30 /wait 600
if exist %SRC%\MANYAPPS.EXE echo GAES3-MANYAPPS-RC=%errorlevel% >COM1
rem     Windows XP's WS_EX_COMPOSITED through the installed user32.dll
rem     (-> ExUser): Chrome 49's bubbles and pop-ups are created with it
if exist %SRC%\COMPOSIT.EXE %SRC%\COMPOSIT.EXE
if exist %SRC%\COMPOSIT.EXE echo GAES3-COMPOSIT-RC=%errorlevel% >COM1
rem     Windows XP's NtSuspendProcess / NtResumeProcess through the installed
rem     ntdll.dll (-> ExNtdll): Chrome 49's crash handler suspends a crashed
rem     process with them
if exist %SRC%\SUSPPROC.EXE %SRC%\SUSPPROC.EXE
if exist %SRC%\SUSPPROC.EXE echo GAES3-SUSPPROC-RC=%errorlevel% >COM1
rem     The processor features Windows XP's kernel reports to every program
rem     (IsProcessorFeaturePresent): the SSE2 entry Windows 2000's kernel
rem     never sets comes from the ExNtos.sys kernel driver the installer
rem     adds -- Mypal 78 and Chrome 49 choose their SSE2 code with it; every
rem     entry against XP's rule, SSE2 code running, XMM state kept
if exist %SRC%\PROCFEAT.EXE %SRC%\PROCFEAT.EXE
if exist %SRC%\PROCFEAT.EXE echo GAES3-PROCFEAT-RC=%errorlevel% >COM1
rem     Windows XP's fast system calls: the installed ntdll.dll's
rem     KiFastSystemCall, KiFastSystemCallRet and KiIntSystemCall (XP's bytes)
rem     and SharedUserData's SystemCall / SystemCallReturn, which the ExNtos.sys
rem     kernel driver sets with the processor's SYSENTER entry; services
rem     entered with XP's stub through each entry, threads at once, a debugger
rem     single-stepping through SYSENTER -- the answers Windows XP SP3 gives
if exist %SRC%\FASTCALL.EXE %SRC%\FASTCALL.EXE
if exist %SRC%\FASTCALL.EXE echo GAES3-FASTCALL-RC=%errorlevel% >COM1
rem     A satisfied wait for ALL of several objects answers as on Windows XP
rem     (WAIT_OBJECT_0 / WAIT_ABANDONED_0, never an object's index) through
rem     the installed ntdll.dll's NtWaitForMultipleObjects routine:
rem     kernel32's WaitForMultipleObjects, user32's MsgWaitForMultipleObjects,
rem     the native call; every other answer as before
if exist %SRC%\WAITALLT.EXE %SRC%\WAITALLT.EXE
if exist %SRC%\WAITALLT.EXE echo GAES3-WAITALL-RC=%errorlevel% >COM1
rem     Windows XP's process information answers (NtQuerySystemInformation)
rem     through the installed ntdll.dll's routine and the ExNtos.sys kernel
rem     driver: class 57 -- layout, kernel stacks, start addresses, page
rem     directory frames, length and probe rules -- and class 5 given a
rem     buffer too small reporting the size it needs, which Chrome 49's
rem     crash handler sizes its buffer from
if exist %SRC%\EXTPROC.EXE %SRC%\EXTPROC.EXE
if exist %SRC%\EXTPROC.EXE echo GAES3-EXTPROC-RC=%errorlevel% >COM1
rem     Windows XP's SystemExtendedHandleInformation (class 64) through the
rem     same routine and driver -- Chrome 49's crash handler reads the
rem     crashed process's handles with it: layout, length rules, own
rem     handles against class 16, probe rules
if exist %SRC%\HANDLEX.EXE %SRC%\HANDLEX.EXE
if exist %SRC%\HANDLEX.EXE echo GAES3-HANDLEX-RC=%errorlevel% >COM1
rem     Windows XP's process image names (classes 5 and 57) through the
rem     same routine and driver -- the whole file name, in any script,
rem     as the file system names it (Task Manager, Toolhelp32's
rem     szExeFile): copies of itself with long and non-Latin names
if exist %SRC%\PNAMES.EXE %SRC%\PNAMES.EXE
if exist %SRC%\PNAMES.EXE echo GAES3-PNAMES-RC=%errorlevel% >COM1
rem     Windows XP's ProcessImageFileName (NtQueryInformationProcess class
rem     27) through ntdll's routine and the same driver, and psapi's
rem     GetProcessImageFileNameW/A built on it as XP's psapi builds them --
rem     Mypal imports GetProcessImageFileNameW: the "\Device\..." name, the
rem     size and access rules, the buffer-too-small answers
if exist %SRC%\PIMAGE.EXE %SRC%\PIMAGE.EXE
if exist %SRC%\PIMAGE.EXE echo GAES3-PIMAGE-RC=%errorlevel% >COM1
rem     Windows XP's stack traces: kernel32's and ntdll's
rem     RtlCaptureStackBackTrace and ntdll's RtlWalkFrameChain (-> ExNtdll),
rem     which every Chromium-based browser calls all the time -- a known
rem     chain, a NULL hash, the 64-frame limit, and the walk's stops at a
rem     broken chain (Supermium 150 died in the walk ExWrapper had before)
if exist %SRC%\STACKBT.EXE %SRC%\STACKBT.EXE
if exist %SRC%\STACKBT.EXE echo GAES3-STACKBT-RC=%errorlevel% >COM1
rem     Windows XP's SID strings: ConvertStringSidToSidW / A (-> ExAdvapi)
rem     read the SDDL two-letter SID strings ("WD", "BA", "LA", ...) as XP's
rem     do; Supermium 150 converts "WD" at start-up
if exist %SRC%\SIDSTR.EXE %SRC%\SIDSTR.EXE
if exist %SRC%\SIDSTR.EXE echo GAES3-SIDSTR-RC=%errorlevel% >COM1
rem     Every loaded DLL at the address it is linked for, as on Windows XP:
rem     the augmented system DLLs (one grown into a neighbour is moved by the
rem     installer -- gdi32 reached ntdll) and ExWrapper's modules (one block
rem     at 0x5C000000, clear of chrome.dll and the other big application DLLs)
if exist %SRC%\IMGBASE.EXE %SRC%\IMGBASE.EXE
if exist %SRC%\IMGBASE.EXE echo GAES3-IMGBASE-RC=%errorlevel% >COM1
rem     A program whose image imports nothing starts with kernel32 loaded,
rem     as Windows XP's loader loads it for every GUI or console image (the
rem     augmented ntdll's LdrInitializeThunk); AnyDesk's packer stub is one.
rem     Without it the process dies at its first instruction (0xC0000005).
if exist %SRC%\NOIMPORT.EXE %SRC%\NOIMPORT.EXE
if exist %SRC%\NOIMPORT.EXE echo GAES3-NOIMPORT-RC=%errorlevel% >COM1
rem     Windows XP's fiber conversion: ConvertFiberToThread (-> ExKernel)
rem     with the TEB byte HasFiberData that ConvertThreadToFiber and
rem     DeleteFiber keep as XP's do, and user32's IsGUIThread (-> ExUser);
rem     AnyDesk imports both. The same answers as on Windows XP SP3.
if exist %SRC%\FIBERS.EXE %SRC%\FIBERS.EXE
if exist %SRC%\FIBERS.EXE echo GAES3-FIBERS-RC=%errorlevel% >COM1
rem     Windows XP's AttachConsole: a copy of the test started without a
rem     console (as a GUI program is) joins this batch's console with
rem     AttachConsole(ATTACH_PARENT_PROCESS) -- ExKernel naming the target,
rem     ExConsrv attaching it inside csrss -- writes there, gets a Ctrl+Break
rem     of its own group, frees the console and attaches again. The same
rem     answers as on Windows XP SP3.
if exist %SRC%\ATTACHC.EXE %SRC%\ATTACHC.EXE
if exist %SRC%\ATTACHC.EXE echo GAES3-ATTACHC-RC=%errorlevel% >COM1
rem     Windows XP's layer inheritance (__COMPAT_LAYER, ExCompat): started by
rem     ExSpoof with Windows XP SP3, LAYERINH hands the WINXPSP3 layer to the
rem     programs it starts -- with its environment or a block naming the layer
rem     (Unicode and ANSI), to LAYERCON without user32 as well; a block without
rem     it, system programs (the variable dropped there, kept by cmd.exe) and
rem     the system directory see Windows 2000; a layer saved for a program's
rem     long path passes on too. Run plainly, nothing is layered. The same
rem     rules Windows XP SP3 follows with its own layers.
if exist %SRC%\LAYERINH.EXE "%EXW%\ExSpoof.exe" /quiet %SRC%\LAYERINH.EXE /tree 5103 5004 WINXPSP3
if exist %SRC%\LAYERINH.EXE echo GAES3-LAYERINH-RC=%errorlevel% >COM1
if exist %SRC%\LAYERINH.EXE %SRC%\LAYERINH.EXE /plain 5004
if exist %SRC%\LAYERINH.EXE echo GAES3-LAYERPLAIN-RC=%errorlevel% >COM1
rem     The machine's sessions through wtsapi32: WTSEnumerateSessions and
rem     WTSQuerySessionInformation (-> ExAdvapi on a machine without a
rem     terminal server) describe the console session -- "Console", active,
rem     this user and domain from ExWinlogon's record -- with Windows XP's
rem     answers to every class and refusal. AnyDesk's service lists them.
if exist %SRC%\WTSSESS.EXE %SRC%\WTSSESS.EXE
if exist %SRC%\WTSSESS.EXE echo GAES3-WTSSESS-RC=%errorlevel% >COM1
rem     Windows XP's session-change notifications: a service that accepts
rem     SERVICE_ACCEPT_SESSIONCHANGE starts (Windows 2000's controller refuses
rem     the bit) and gets WTS_SESSION_LOCK / UNLOCK, and so does a window
rem     registered with WTSRegisterSessionNotification -- recorded by
rem     ExWinlogon, ExWrapper's winlogon package. The test locks the
rem     workstation; the harness unlocks it ("SVCSESS: LOCKED").
if exist %SRC%\SVCSESS.EXE %SRC%\SVCSESS.EXE
if exist %SRC%\SVCSESS.EXE echo GAES3-SVCSESS-RC=%errorlevel% >COM1
rem     The service controller serves programs while Windows is still starting
rem     the automatic services (ExAdvapi's part of services.exe): what the
rem     services that GINST.BAT created before the restart have seen; this prints
rem     it and removes them
if exist %SRC%\SVCJOIN.EXE %SRC%\SVCJOIN.EXE
if exist %SRC%\SVCJOIN.EXE echo GAES3-SVCJOIN-RC=%errorlevel% >COM1
rem     Windows XP's raw input through the installed user32.dll (-> ExUser):
rem     SDL2.dll, which Steam's SteamUI.dll imports, needs it -- the device
rem     list and information, registrations, keyboard and mouse input read as
rem     WM_INPUT, GetRawInputBuffer, RIDEV_NOLEGACY
if exist %SRC%\RAWINPT.EXE %SRC%\RAWINPT.EXE
if exist %SRC%\RAWINPT.EXE echo GAES3-RAWIN-RC=%errorlevel% >COM1
rem     ... and the mice's own records it is made of, which ExNtos.sys gives
rem     ExUser: every mouse watched and named, wrong requests, many listeners,
rem     threads at once
if exist %SRC%\RAWPTR.EXE %SRC%\RAWPTR.EXE
if exist %SRC%\RAWPTR.EXE echo GAES3-RAWPTR-RC=%errorlevel% >COM1
rem     Windows XP's quick search for the drives of an IDE channel, given to
rem     Windows 2000's atapi.sys by ExNtos.sys: every channel searched again and
rem     timed, then searches for 20 seconds while two threads compare files
if exist %SRC%\IDESRCHT.EXE %SRC%\IDESRCHT.EXE 20
if exist %SRC%\IDESRCHT.EXE echo GAES3-IDESRCH-RC=%errorlevel% >COM1
rem     Windows XP's credential prompt (credui.dll, from the xpsys payload)
rem     and the Credential Manager helpers it imports from the installed
rem     advapi32.dll (-> ExAdvapi); Outlook and SharePoint Workspace load it
rem     for their password prompts
if exist %SRC%\CREDUIT.EXE %SRC%\CREDUIT.EXE
if exist %SRC%\CREDUIT.EXE echo GAES3-CREDUI-RC=%errorlevel% >COM1
rem     Windows XP's STGOPTIONS version 2 through the installed ole32.dll
rem     (-> ExOle): Publisher creates the scratch file of every publication
rem     with it
if exist %SRC%\STGOPTT.EXE %SRC%\STGOPTT.EXE
if exist %SRC%\STGOPTT.EXE echo GAES3-STGOPT-RC=%errorlevel% >COM1
rem     Windows XP's names for functions Windows 2000's comctl32.dll and
rem     shell32.dll export by ordinal only (the installed, augmented DLLs):
rem     Office looks up SetWindowSubclass and SHRestricted by name
if exist %SRC%\XPNAMEST.EXE %SRC%\XPNAMEST.EXE
if exist %SRC%\XPNAMEST.EXE echo GAES3-XPNAMES-RC=%errorlevel% >COM1
rem     the Windows XP functions the installed msvcrt.dll and kernel32.dll
rem     export for every program (MinGW programs need __iob_func): imported
rem     by name, so the test does not start if one is missing
if exist %SRC%\XPEXPT.EXE %SRC%\XPEXPT.EXE
if exist %SRC%\XPEXPT.EXE echo GAES3-XPEXP-RC=%errorlevel% >COM1
rem     the Windows XP kernel32 functions ExKernel had implemented before the
rem     installed kernel32.dll exported them, now Windows XP SP3's code: 8.3
rem     names, pointer encoding, the code page file name, firmware variables,
rem     NUMA (the kernel's classes through ExNtos.sys), the geographical
rem     locations, the LZ family, DebugBreakProcess with a debugged child
if exist %SRC%\XPK32T.EXE %SRC%\XPK32T.EXE
if exist %SRC%\XPK32T.EXE echo GAES3-XPK32-RC=%errorlevel% >COM1
rem     the second round: advapi32's MD4 / MD5 / SHA-1 primitives (every
rem     context byte), RegSaveKeyExW / A, IsTokenUntrusted, the CodeAuthz names;
rem     shell32's SHTestTokenMembership; gdi32's GdiGetBitmapBitsSize
if exist %SRC%\XPEXP2T.EXE %SRC%\XPEXP2T.EXE
if exist %SRC%\XPEXP2T.EXE echo GAES3-XPEXP2-RC=%errorlevel% >COM1
rem     shell32's SHSetLocalizedName (Windows XP's, from ExShell): the
rem     desktop.ini entries, the system folder, the refusals, the rename
if exist %SRC%\XPLOCNT.EXE %SRC%\XPLOCNT.EXE
if exist %SRC%\XPLOCNT.EXE echo GAES3-XPLOCN-RC=%errorlevel% >COM1
rem     Windows Vista's exception handling in msvcrt (from ExMsvcrt): C++ code
rem     built for Vista (__CxxFrameHandler3 / 2), Visual C++ 2005's EH4 frames
rem     (_except_handler4_common) and the Vista names msvcrt publishes
if exist %SRC%\VISTAEHT.EXE %SRC%\VISTAEHT.EXE
if exist %SRC%\VISTAEHT.EXE echo GAES3-VISTAEH-RC=%errorlevel% >COM1
rem     the third round: msvcrt's scanf engine, wide console functions and
rem     __crt* wrappers; ntdll's lock-free SList and the debug-print filter
if exist %SRC%\XPMSV3T.EXE %SRC%\XPMSV3T.EXE
if exist %SRC%\XPMSV3T.EXE echo GAES3-XPMSV3-RC=%errorlevel% >COM1
if exist %SRC%\XPNTD3T.EXE %SRC%\XPNTD3T.EXE
if exist %SRC%\XPNTD3T.EXE echo GAES3-XPNTD3-RC=%errorlevel% >COM1
rem     Windows XP's EnumerateTraceGuids over Windows 2000's WMI service
if exist %SRC%\TRACEGT.EXE %SRC%\TRACEGT.EXE
if exist %SRC%\TRACEGT.EXE echo GAES3-TRACEG-RC=%errorlevel% >COM1
rem     setupapi's Windows XP names: the renamed functions and ExSetup's Windows XP code
if exist %SRC%\XPSETUPT.EXE %SRC%\XPSETUPT.EXE
if exist %SRC%\XPSETUPT.EXE echo GAES3-XPSETUP-RC=%errorlevel% >COM1
rem     wintrust's Windows XP catalog administrator functions (-> ExTrust): a
rem     catalog added to the driver catalogs, resolved and removed again
if exist %SRC%\CATRMT.EXE %SRC%\CATRMT.EXE
if exist %SRC%\CATRMT.EXE echo GAES3-CATRMT-RC=%errorlevel% >COM1
rem     rpcrt4's Windows XP RpcServerUnregisterIfEx (-> ExRpcrt4): an RPC server
rem     and its own client, an interface's strict context handles destroyed
if exist %SRC%\RPCUNRT.EXE %SRC%\RPCUNRT.EXE
if exist %SRC%\RPCUNRT.EXE echo GAES3-RPCUNRT-RC=%errorlevel% >COM1
rem     rpcrt4's Windows XP RpcServerInqCallAttributesW and A (-> ExRpcrt4): an
rem     RPC server asks who calls it
if exist %SRC%\RPCCALLR.EXE %SRC%\RPCCALLR.EXE
if exist %SRC%\RPCCALLR.EXE echo GAES3-RPCCALLR-RC=%errorlevel% >COM1
rem     advapi32's Windows XP LogonUserExW / LogonUserExA (-> ExAdvapi), as
rem     LocalSystem through a temporary service of the test's own
if exist %SRC%\LOGONEXT.EXE %SRC%\LOGONEXT.EXE
if exist %SRC%\LOGONEXT.EXE echo GAES3-LOGONEXT-RC=%errorlevel% >COM1
rem     ExCompat's kernel image version presentation: the kernel image's
rem     version block as on disk in a program that is not presented, Windows
rem     XP SP3's kernel image (5.1.2600.5512) in one given Windows XP SP3 --
rem     by ExCompat's store, then by ExSpoof at launch
if exist %SRC%\KRNLVER.EXE %SRC%\KRNLVER.EXE
if exist %SRC%\KRNLVER.EXE echo GAES3-KRNLVER-RC=%errorlevel% >COM1
if exist %SRC%\KRNLVER.EXE "%EXW%\ExCompatCfg.exe" /set KRNLVER.EXE xpsp3 >nul 2>&1
if exist %SRC%\KRNLVER.EXE %SRC%\KRNLVER.EXE /given
if exist %SRC%\KRNLVER.EXE echo GAES3-KRNLVERGIVEN-RC=%errorlevel% >COM1
if exist %SRC%\KRNLVER.EXE "%EXW%\ExCompatCfg.exe" /del KRNLVER.EXE >nul 2>&1
if exist %SRC%\KRNLVER.EXE "%EXW%\ExSpoof.exe" %SRC%\KRNLVER.EXE /given
if exist %SRC%\KRNLVER.EXE echo GAES3-KRNLVERSPOOF-RC=%errorlevel% >COM1
rem     Windows Installer's external user interface: the service's messages reach
rem     a program's record and string handlers (with their text), and the
rem     restart question is answered "No" -- 3010, no restart (MSIUI1/2.MSI
rem     beside it); and its EXE custom actions run -- immediate, deferred and
rem     LocalSystem, each started with a token from SaferComputeTokenFromLevel
rem     (MSIUI3.MSI); Windows Installer's verbose log goes to MSIUI.LOG
if exist %SRC%\MSIUI.EXE %SRC%\MSIUI.EXE
if exist %SRC%\MSIUI.EXE echo GAES3-MSIUI-RC=%errorlevel% >COM1
rem     Windows Installer follows the program (ExMsi): packages are told the
rem     Windows their program sees, whoever installs, repairs, changes, upgrades
rem     or removes them; a package for Windows XP is recognised by itself
if exist %SRC%\PKGVER.EXE %SRC%\PKGVER.EXE
if exist %SRC%\PKGVER.EXE echo GAES3-PKGVER-RC=%errorlevel% >COM1
rem     "Run as newer NT" (ExSpoof /newer, ExSpoofGui /newer): programs get the
rem     Windows they need, one that refuses is offered a newer one (the test
rem     plays the user), and the menu entries Setup makes
if exist %SRC%\NEWERNT.EXE %SRC%\NEWERNT.EXE
if exist %SRC%\NEWERNT.EXE echo GAES3-NEWERNT-RC=%errorlevel% >COM1
rem     winspool's Windows XP SP2 APD_COPY_FROM_DIRECTORY (-> ExSpool): the files
rem     of Windows' own "Generic / Text Only" driver (installed first from
rem     ntprint.inf) installed under a test name from a folder of their own
if exist %SRC%\PRNDRV.EXE rundll32 printui.dll,PrintUIEntry /ia /m "Generic / Text Only" /f %windir%\inf\ntprint.inf /q
if exist %SRC%\PRNDRV.EXE %SRC%\PRNDRV.EXE
if exist %SRC%\PRNDRV.EXE echo GAES3-PRNDRV-RC=%errorlevel% >COM1
rem     msvcrt's Windows XP SSE2 math routines (-> ExMsvcrt): _set_SSE2_enable,
rem     then ceil / floor / modf / atan / exp / log / log10 / pow and _CIpow /
rem     _CIexp bit for bit Windows XP's, errno and _matherr in the special
rem     cases; on a processor without SSE2 the x87 routines answer (INFO)
if exist %SRC%\SSE2MATH.EXE %SRC%\SSE2MATH.EXE
if exist %SRC%\SSE2MATH.EXE echo GAES3-SSE2MATH-RC=%errorlevel% >COM1
rem     Windows XP's service accounts by name and by SID (advapi32 -> ExAdvapi),
rem     the RPC runtime's mutual-authentication lookup of "LocalService" among them
if exist %SRC%\ACCTNAME.EXE %SRC%\ACCTNAME.EXE
if exist %SRC%\ACCTNAME.EXE echo GAES3-ACCTNAME-RC=%errorlevel% >COM1
rem     Services that run as these accounts, made, changed with the account they
rem     have, as the repair of Office does it, read, started and changed again
if exist %SRC%\SVCACCT.EXE %SRC%\SVCACCT.EXE
if exist %SRC%\SVCACCT.EXE echo GAES3-SVCACCT-RC=%errorlevel% >COM1
rem     Windows XP's Safer token computation (advapi32 -> ExAdvapi) at the five
rem     levels and NtCompareTokens (ntdll -> ExNtdll)
if exist %SRC%\SAFERTOK.EXE %SRC%\SAFERTOK.EXE
if exist %SRC%\SAFERTOK.EXE echo GAES3-SAFERTOK-RC=%errorlevel% >COM1
rem     the service accounts' profiles as Windows XP's userenv makes them
rem     (advapi32 -> ExAdvapi): their security, the classes hives, and from a
rem     service of each account its Local AppData and its own profile written
if exist %SRC%\SVCPROFT.EXE %SRC%\SVCPROFT.EXE
if exist %SRC%\SVCPROFT.EXE echo GAES3-SVCPROFT-RC=%errorlevel% >COM1
rem     Kaspersky Anti-Virus 2019's user-mode needs from Windows XP: psapi's
rem     EnumPageFiles (-> ExKernel), crypt32's subject package of a catalog
rem     member (-> ExCrypt), rpcrt4's RpcServerInqCallAttributesA (-> ExRpcrt4),
rem     setupapi's SetupVerifyInfFile, SetupUninstallOEMInf and
rem     SetupInstallFromInfSection with Windows XP's flags (-> ExSetup),
rem     ntdll's keyed events (-> ExNtdll)
if exist %SRC%\KAVUTEST.EXE %SRC%\KAVUTEST.EXE
if exist %SRC%\KAVUTEST.EXE echo GAES3-KAVUTEST-RC=%errorlevel% >COM1
rem     Windows XP's per-user DWORD system parameters and IsWindowInDestroy
rem     (user32 -> ExUser)
if exist %SRC%\SYSPARAM.EXE %SRC%\SYSPARAM.EXE
if exist %SRC%\SYSPARAM.EXE echo GAES3-SYSPARAM-RC=%errorlevel% >COM1
rem     Windows XP's Text Services Framework (msctf.dll from the XP media) and
rem     ntdll's RtlUnhandledExceptionFilter (-> ExNtdll)
if exist %SRC%\TSFTEST.EXE %SRC%\TSFTEST.EXE
if exist %SRC%\TSFTEST.EXE echo GAES3-TSFTEST-RC=%errorlevel% >COM1
rem     Windows XP's kernel exports (ExNtos.sys): XPKTEST.SYS imports XP's names
rem     and is loaded as a demand-start driver; the WMI checks go through
rem     ExSvcHost's WMI bridge
if exist %SRC%\XPKTEST.EXE %SRC%\XPKTEST.EXE
if exist %SRC%\XPKTEST.EXE echo GAES3-XPKTEST-RC=%errorlevel% >COM1
rem     Windows XP's contract for a WMI provider that registers a callback
rem     (ExNtos.sys): XPWMIP.SYS, built for Windows XP, registers a WPP-style
rem     provider block and deregisters it while a call is still in its routine
if exist %SRC%\XPWMIT.EXE %SRC%\XPWMIT.EXE
if exist %SRC%\XPWMIT.EXE echo GAES3-XPWMIT-RC=%errorlevel% >COM1
rem     Windows XP's event tracing and WMI functions, for programs (advapi32 ->
rem     ExAdvapi, ntdll -> ExNtdll) and for drivers (XPTRACE.SYS on ExNtos.sys):
rem     every part, one after the other
if exist %SRC%\XPTRACE.EXE %SRC%\XPTRACE.EXE
if exist %SRC%\XPTRACE.EXE echo GAES3-XPTRACE-RC=%errorlevel% >COM1
rem     Windows XP's device control codes, which ExNtos.sys answers for Windows
rem     2000's drivers: disks, volumes, hot plug, the CD-ROM drive, the mount
rem     manager, the ATA pass-through; then all of them at once
if exist %SRC%\XPCODES.EXE %SRC%\XPCODES.EXE
if exist %SRC%\XPCODES.EXE echo GAES3-XPCODES-RC=%errorlevel% >COM1
if exist %SRC%\XPCODES.EXE %SRC%\XPCODES.EXE /stress 30
if exist %SRC%\XPCODES.EXE echo GAES3-XPCODES-STRESS-RC=%errorlevel% >COM1
rem     Windows XP's WMI classes (their providers in ExWmiPrv.exe, the formatted
rem     performance classes, events and what Windows does with them by itself),
rem     all of them, and then from many threads at once; its scripting objects
if exist %SRC%\XPWMIC.EXE %SRC%\XPWMIC.EXE
if exist %SRC%\XPWMIC.EXE echo GAES3-XPWMIC-RC=%errorlevel% >COM1
if exist %SRC%\XPWMIC.EXE %SRC%\XPWMIC.EXE /stress 60
if exist %SRC%\XPWMIC.EXE echo GAES3-XPWMIC-STRESS-RC=%errorlevel% >COM1
if exist %SRC%\XPWMIS.VBS cscript //nologo %SRC%\XPWMIS.VBS >COM1
if exist %SRC%\XPWMIS.VBS echo GAES3-XPWMIS-RC=%errorlevel% >COM1
rem     Windows XP's command wmic, as somebody at the keyboard uses it
if exist %SRC%\XPWMICMD.VBS cscript //nologo %SRC%\XPWMICMD.VBS > %LOGS%\XPWMICMD.TXT 2>&1
if exist %SRC%\XPWMICMD.VBS echo GAES3-XPWMICMD-RC=%errorlevel% >COM1
if exist %LOGS%\XPWMICMD.TXT find "FAIL" < %LOGS%\XPWMICMD.TXT >COM1
if exist %LOGS%\XPWMICMD.TXT find "RESULT" < %LOGS%\XPWMICMD.TXT >COM1
echo GAES3-XPWMICMD-DONE >COM1
rem     Windows XP's rule for a Plug and Play driver started before any device
rem     uses it (ExNtos.sys): XPPNPP.SYS, built for Windows XP, sets AddDevice
rem     and makes a control device, and stays loaded; XPPNP0.SYS, built for
rem     Windows 2000, keeps Windows 2000's rule
if exist %SRC%\XPPNPT.EXE %SRC%\XPPNPT.EXE
if exist %SRC%\XPPNPT.EXE echo GAES3-XPPNPT-RC=%errorlevel% >COM1
rem     The settings ExNtos.sys writes for a vendor's driver built for Windows XP
rem     before its DriverEntry runs (Kaspersky's klif: its own Windows 2000
rem     switches), proven with XPDRVSP.SYS, which reads its switches in DriverEntry
if exist %SRC%\XPDRVST.EXE %SRC%\XPDRVST.EXE
if exist %SRC%\XPDRVST.EXE echo GAES3-XPDRVST-RC=%errorlevel% >COM1
rem     Windows XP's HidNotifyPresence, DllInitialize and DllUnload of
rem     hidclass.sys (ExNtos.sys): the collections of a virtual HID device
rem     that comes and goes while programs use them (XPHIDP.SYS)
if exist %SRC%\XPHIDT.EXE %SRC%\XPHIDT.EXE
if exist %SRC%\XPHIDT.EXE echo GAES3-XPHIDT-RC=%errorlevel% >COM1
rem     What Microsoft's driver frameworks need of Windows XP: a failed device
rem     that can be started again (ExNtos.sys; DEVREST.SYS's own device), the
rem     models section of an INF for Windows XP (ExSetup), security descriptors
rem     as text (ExAdvapi), and the service host's rules for services made for
rem     Windows XP's (ExAdvapi; SVCHTST1.DLL, SVCHTST2.DLL)
if exist %SRC%\DEVREST.EXE %SRC%\DEVREST.EXE
if exist %SRC%\DEVREST.EXE echo GAES3-DEVREST-RC=%errorlevel% >COM1
if exist %SRC%\DRVMODEL.EXE %SRC%\DRVMODEL.EXE
if exist %SRC%\DRVMODEL.EXE echo GAES3-DRVMODEL-RC=%errorlevel% >COM1
rem     ... and a USB device that says itself which driver it is for, by
rem     Microsoft's descriptors (ExNtos.sys). The devices are plugged in by the
rem     harness (run-acceptance.sh) when the test says that it is ready
if exist %SRC%\MSDESC.EXE %SRC%\MSDESC.EXE
if exist %SRC%\MSDESC.EXE echo GAES3-MSDESC-RC=%errorlevel% >COM1
if exist %SRC%\SDDLTXT.EXE %SRC%\SDDLTXT.EXE
if exist %SRC%\SDDLTXT.EXE echo GAES3-SDDLTXT-RC=%errorlevel% >COM1
if exist %SRC%\SVCHTEST.EXE %SRC%\SVCHTEST.EXE
if exist %SRC%\SVCHTEST.EXE echo GAES3-SVCHTEST-RC=%errorlevel% >COM1
if exist %SRC%\USERNAME.EXE %SRC%\USERNAME.EXE
if exist %SRC%\USERNAME.EXE echo GAES3-USERNAME-RC=%errorlevel% >COM1
if exist %SRC%\MODREF.EXE %SRC%\MODREF.EXE
if exist %SRC%\MODREF.EXE echo GAES3-MODREF-RC=%errorlevel% >COM1
rem     Windows XP functions of ntdll, kernel32, advapi32, dnsapi, shell32 and
rem     winsta, each with a stress of its own. CONSNOTE.EXE locks the workstation
rem     and the harness (run-acceptance.sh) unlocks it
if exist %SRC%\HIVEUNL.EXE %SRC%\HIVEUNL.EXE
if exist %SRC%\HIVEUNL.EXE echo GAES3-HIVEUNL-RC=%errorlevel% >COM1
if exist %SRC%\SHORTNAM.EXE %SRC%\SHORTNAM.EXE
if exist %SRC%\SHORTNAM.EXE echo GAES3-SHORTNAM-RC=%errorlevel% >COM1
if exist %SRC%\XPBASEFN.EXE %SRC%\XPBASEFN.EXE
if exist %SRC%\XPBASEFN.EXE echo GAES3-XPBASEFN-RC=%errorlevel% >COM1
if exist %SRC%\IDLETASK.EXE %SRC%\IDLETASK.EXE
if exist %SRC%\IDLETASK.EXE echo GAES3-IDLETASK-RC=%errorlevel% >COM1
if exist %SRC%\XPCRED.EXE %SRC%\XPCRED.EXE
if exist %SRC%\XPCRED.EXE echo GAES3-XPCRED-RC=%errorlevel% >COM1
if exist %SRC%\SAFERPOL.EXE %SRC%\SAFERPOL.EXE
if exist %SRC%\SAFERPOL.EXE echo GAES3-SAFERPOL-RC=%errorlevel% >COM1
if exist %SRC%\DNSCONF.EXE %SRC%\DNSCONF.EXE
if exist %SRC%\DNSCONF.EXE echo GAES3-DNSCONF-RC=%errorlevel% >COM1
if exist %SRC%\AUTOPLAY.EXE %SRC%\AUTOPLAY.EXE
if exist %SRC%\AUTOPLAY.EXE echo GAES3-AUTOPLAY-RC=%errorlevel% >COM1
if exist %SRC%\CONSNOTE.EXE %SRC%\CONSNOTE.EXE
if exist %SRC%\CONSNOTE.EXE echo GAES3-CONSNOTE-RC=%errorlevel% >COM1
rem     Windows XP's DualView (ExNtos.sys): one adapter, two independent
rem     displays (XPDVP.SYS, XPDVD.DLL), where the machine has the adapter; the
rem     desktop is changed in every way, then under stress for a minute
if not exist %SRC%\XPDVT.EXE goto no_dualview
%SRC%\XPDVT.EXE present
if errorlevel 1 goto no_dualview
%SRC%\XPDVT.EXE install
%SRC%\XPDVT.EXE
%SRC%\XPDVT.EXE stress 60
%SRC%\XPDVT.EXE remove
:no_dualview
if exist %SRC%\XPDVT.EXE echo GAES3-XPDVT-RC=%errorlevel% >COM1
rem     Windows XP's HTTP Server API (httpapi.dll and http.sys from the XP media)
if exist %SRC%\HTTPAPIT.EXE %SRC%\HTTPAPIT.EXE
if exist %SRC%\HTTPAPIT.EXE echo GAES3-HTTPAPI-RC=%errorlevel% >COM1
rem     uxtheme.dll (ExUxTheme) as Windows XP's uxtheme answers with no visual
rem     style: the export table, OpenThemeData, the window properties, the
rem     parent background, the system values, EnableTheming (the user's setting
rem     put back) and a theme file's documentation (UXTTHEME.MSS next to it)
if exist %SRC%\UXTHEMET.EXE %SRC%\UXTHEMET.EXE
if exist %SRC%\UXTHEMET.EXE echo GAES3-UXTHEME-RC=%errorlevel% >COM1
rem     Direct3D 9 / 8 (Windows XP's d3d9.dll, d3d8.dll, d3d8thk.dll) and their
rem     kernel road, gdi32's DdEntry1..56 (-> ExGdi -> Windows 2000 gdi32's own
rem     system calls): the display's DirectDraw object through the kernel, the
rem     adapter, its mode and HAL against the machine's own view
if exist %SRC%\D3D9TEST.EXE %SRC%\D3D9TEST.EXE
if exist %SRC%\D3D9TEST.EXE echo GAES3-D3D9-RC=%errorlevel% >COM1
rem     Windows XP's printer DEVMODE check through the installed winspool.drv
rem     (-> ExSpool), which Office looks up before it prints a document's
rem     printer settings
if exist %SRC%\DEVMODET.EXE %SRC%\DEVMODET.EXE
if exist %SRC%\DEVMODET.EXE echo GAES3-DEVMODE-RC=%errorlevel% >COM1
rem     Windows XP's activeds #29 / #30 through the installed activeds.dll
rem     (-> ExAds): security descriptors between their binary form and ADSI's
rem     objects, each result compared with Windows XP SP3's; every result in
rem     LOGS\ADSSD.TXT
if exist %SRC%\ADSSDT.EXE %SRC%\ADSSDT.EXE %LOGS%\ADSSD.TXT
if exist %SRC%\ADSSDT.EXE echo GAES3-ADSSD-RC=%errorlevel% >COM1
rem     Windows XP's minidump writer and reader through the installed dbghelp.dll
rem     (-> ExDbghelp), which Windows XP's error reporting and Office's crash
rem     reporter use: every dump compared byte for byte with Windows XP's own
rem     dbghelp.dll when the test lab staged it (a differing pair stays in \MDUMPS)
if exist %SRC%\MDUMPT.EXE %SRC%\MDUMPT.EXE
if exist %SRC%\MDUMPT.EXE echo GAES3-MDUMP-RC=%errorlevel% >COM1

rem     MSXML 6.0, which Office's setup asks for first of all, and MSXML 3.0 as
rem     SharePoint Workspace needs it: the installer has put both in place; nothing
rem     here installs them
if exist %SRC%\MSXMLT.VBS cscript //nologo %SRC%\MSXMLT.VBS > %LOGS%\MSXMLT.TXT 2>&1
if exist %SRC%\MSXMLT.VBS echo GAES3-MSXML-RC=%errorlevel% >COM1
if exist %LOGS%\MSXMLT.TXT find "FAIL" < %LOGS%\MSXMLT.TXT >COM1

rem     Windows File Protection: its own question about every protected file, and
rem     damaged files -- of Windows 2000's and of ExWrapper's -- that it is to put
rem     right again
if exist %SRC%\FILETRST.EXE %SRC%\FILETRST.EXE /damage
if exist %SRC%\FILETRST.EXE echo GAES3-FILETRST-RC=%errorlevel% >COM1

rem --- 4. (full run) Installer logging policy, Office config, the silent
rem        install, and its Installer logs ---
if /i "%MODE%"=="CHECK" goto state
regedit /s %SRC%\MSILOG.REG
rem     userenv's own verbose log (%SystemRoot%\Debug\UserMode\userenv.log) records
rem     every LoadUserProfile -- including the ones the Service Control Manager makes
rem     for services that run as LocalService / NetworkService
if exist %SRC%\USERENV.REG regedit /s %SRC%\USERENV.REG
if exist "%TEMP%\MSI*.LOG" del /q "%TEMP%\MSI*.LOG"
if exist "%SystemRoot%\Temp\MSI*.LOG" del /q "%SystemRoot%\Temp\MSI*.LOG"
set OIC=%SystemDrive%\OIC.XML
echo ^<Configuration Product="ProPlus"^> >%OIC%
echo  ^<Display Level="none" CompletionNotice="no" SuppressModal="yes" AcceptEula="yes" /^> >>%OIC%
echo  ^<Logging Type="verbose" Path="%LOGS%" Template="OSETUP(*).txt" /^> >>%OIC%
echo  ^<INSTALLLOCATION Value="%SRC%\Microsoft Office" /^> >>%OIC%
echo  ^<Setting Id="SETUP_REBOOT" Value="Never" /^> >>%OIC%
echo ^</Configuration^> >>%OIC%
"%EXW%\ExCompatCfg.exe" /set osppsvc.exe xpsp3 >nul 2>&1
"%EXW%\ExCompatCfg.exe" /relax osppsvc.exe >nul 2>&1
"%EXW%\ExCompatCfg.exe" /set setup.exe xpsp3 >nul 2>&1
"%EXW%\ExCompatCfg.exe" /relax setup.exe >nul 2>&1
"%EXW%\ExCompatCfg.exe" /set ose.exe xpsp3 >nul 2>&1
"%EXW%\ExCompatCfg.exe" /relax ose.exe >nul 2>&1
"%EXW%\ExCompatCfg.exe" /enable >nul 2>&1
echo GAES3-LAUNCH-SETUP >COM1
"%EXW%\ExSpoof.exe" %SRC%\OFF\setup.exe /config %OIC%
echo GAES3-SETUP-RETURNED rc=%errorlevel% >COM1
copy /y "%TEMP%\MSI*.LOG" %LOGS%\MSI\ >nul 2>&1
copy /y "%SystemRoot%\Temp\MSI*.LOG" %LOGS%\MSI\ >nul 2>&1
dir "%TEMP%\MSI*.LOG" "%SystemRoot%\Temp\MSI*.LOG" > %LOGS%\MSILIST.TXT 2>&1
echo GAES3-MSILOGS-COPIED >COM1

rem --- 5. SPP, userenv and profile state ---
:state
regedit /e %LOGS%\SPPREG.TXT "HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\OfficeSoftwareProtectionPlatform"
regedit /e %LOGS%\OFF14REG.TXT "HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Office\14.0\Registration"
dir /s /b "%ALLUSERSPROFILE%\Microsoft\OfficeSoftwareProtectionPlatform" > %LOGS%\SPPSTORE.TXT 2>&1
if exist "%SystemRoot%\Debug\UserMode\userenv.log" copy /y "%SystemRoot%\Debug\UserMode\userenv.log" %LOGS%\USERENV.TXT >nul
regedit /e %LOGS%\PROFLIST.TXT "HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList"

rem --- 5b. ExVersion: kernel32's version functions answered by the module that
rem        asks -- the Office 2010 family's modules see Windows XP SP3 in any
rem        program, everything else keeps Windows 2000's answers -- then
rem        MSO.DLL, GROOVEEX.DLL and Simple MAPI in this program, which is not
rem        Office; and again with the program itself given Windows XP SP3 by
rem        ExCompat (every module then sees it) ---
if exist %SRC%\VERSIONT.EXE %SRC%\VERSIONT.EXE /office "%SRC%\Microsoft Office\Office14"
if exist %SRC%\VERSIONT.EXE echo GAES3-VERSION-RC=%errorlevel% >COM1
if exist %SRC%\VERSIONT.EXE "%EXW%\ExCompatCfg.exe" /set VERSIONT.EXE xpsp3 >nul 2>&1
if exist %SRC%\VERSIONT.EXE %SRC%\VERSIONT.EXE /given
if exist %SRC%\VERSIONT.EXE echo GAES3-VERSIONGIVEN-RC=%errorlevel% >COM1
if exist %SRC%\VERSIONT.EXE "%EXW%\ExCompatCfg.exe" /del VERSIONT.EXE >nul 2>&1

rem --- 6. the installed Office, checked: licensing, applications, logs ---
call %SRC%\OFFCHECK.BAT
echo GAES3-DONE >COM1
:end
