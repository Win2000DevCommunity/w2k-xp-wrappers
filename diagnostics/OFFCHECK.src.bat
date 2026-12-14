@echo off
rem ===========================================================================
rem OFFCHECK.BAT -- check an installed Office 2010 on Windows 2000 + ExWrapper.
rem Called by GOFFAES3.BAT (phase B of a test run) with SRC = the data disk and
rem LOGS = its LOGS folder:
rem
rem   1. Side-by-Side as COM uses it: load Office's WMI provider OSPPWMI.DLL the
rem      way COM loads an in-process server and list the modules it resolves
rem      to -- its Visual C++ 2008 runtime must come from the WinSxS store
rem      (OFFSMOKE.EXE /load); and Outlook's Social Connector add-in the same
rem      way (Internet Explorer's feature control, ExUrlmon), and Office's ink
rem      analysis IACOM2.DLL (Windows XP's error reporting, faultrep.dll);
rem   2. licensing: Office's own OSPP.VBS /dstatus, which goes through that WMI
rem      provider (and the WMI utility classes it creates, system32\wbem\
rem      wmiutils.dll) and the Office Software Protection Platform service;
rem   3. every installed application's start-up (OFFSMOKE.EXE), each started the
rem      way Explorer starts it, from the user's profile folder; then documents
rem      created, saved (2010, 97-2003, PDF) and reopened through Word's,
rem      Excel's, PowerPoint's, Access's and Publisher's automation, and an
rem      Excel chart and Word WordArt drawn by Office's graphics engine
rem      (OFFDOC.VBS);
rem   4. logs: WMI (wbem\Logs), Dr. Watson, and the Application/System event logs.
rem
rem Results go to COM1 (OFFCHECK-* markers, the tool's OSMOKE: lines and the
rem script's OFFDOC: lines) and to
rem %LOGS%. Every path is derived at run time.
rem ===========================================================================
echo OFFCHECK-START >COM1
if "%LOGS%"=="" set LOGS=%SRC%\LOGS
if not exist %LOGS% mkdir %LOGS%

rem --- the Office folder: where the test runs install it, else the default ---
set OFFICE14=%SRC%\Microsoft Office\Office14
if not exist "%OFFICE14%\OSPP.VBS" set OFFICE14=%ProgramFiles%\Microsoft Office\Office14
if not exist "%OFFICE14%\OSPP.VBS" echo OFFCHECK-NO-OFFICE >COM1
if not exist "%OFFICE14%\OSPP.VBS" goto logs
echo OFFCHECK-OFFICE=%OFFICE14% >COM1

rem --- 1. OSPPWMI.DLL through Side-by-Side, as COM loads it ---
set SHARED=%CommonProgramFiles%
if "%SHARED%"=="" set SHARED=%ProgramFiles%\Common Files
set OSPPWMI=%SHARED%\Microsoft Shared\OfficeSoftwareProtectionPlatform\OSPPWMI.DLL
if not exist "%OSPPWMI%" echo OFFCHECK-NO-OSPPWMI >COM1
if exist "%OSPPWMI%" %SRC%\OFFSMOKE.EXE /load "%OSPPWMI%" > %LOGS%\OSPPWMI.TXT
if exist "%OSPPWMI%" echo OFFCHECK-OSPPWMI-LOAD-RC=%errorlevel% >COM1

rem --- 1a. Outlook's Social Connector add-in, loaded as Outlook loads it: it
rem         imports urlmon!CoInternetSetFeatureEnabled (Internet Explorer's
rem         feature control, Windows XP SP2's), which the augmented urlmon.dll
rem         forwards to ExUrlmon -- RC 0 when every import resolves ---
set SOCIALCONNECTOR=%OFFICE14%\SOCIALCONNECTOR.DLL
if not exist "%SOCIALCONNECTOR%" echo OFFCHECK-NO-SOCIALCONNECTOR >COM1
if exist "%SOCIALCONNECTOR%" %SRC%\OFFSMOKE.EXE /load "%SOCIALCONNECTOR%" > %LOGS%\SOCIALCONNECTOR.TXT
if exist "%SOCIALCONNECTOR%" echo OFFCHECK-SOCIALCONNECTOR-LOAD-RC=%errorlevel% >COM1

rem --- 1b0. Office's ink analysis, IACOM2.DLL, loaded the same way: it imports
rem         faultrep.dll (Windows XP's error reporting, from the user's XP media
rem         through the installer's xpsys payload), whose ntdll imports Windows
rem         2000 lacks (LdrLockLoaderLock, LdrUnlockLoaderLock, _vsnwprintf) the
rem         augmented ntdll.dll forwards to ExNtdll -- RC 0 when all resolve ---
set IACOM2=%SHARED%\Microsoft Shared\OFFICE14\IACOM2.DLL
if not exist "%IACOM2%" echo OFFCHECK-NO-IACOM2 >COM1
if exist "%IACOM2%" %SRC%\OFFSMOKE.EXE /load "%IACOM2%" > %LOGS%\IACOM2.TXT
if exist "%IACOM2%" echo OFFCHECK-IACOM2-LOAD-RC=%errorlevel% >COM1
if exist "%SystemRoot%\system32\faultrep.dll" echo OFFCHECK-FAULTREP-PRESENT >COM1
if not exist "%SystemRoot%\system32\faultrep.dll" echo OFFCHECK-NO-FAULTREP >COM1

rem --- 1b. Windows XP's WMI utility classes, which OSPPWMI.DLL creates (the
rem         path parser in Initialize, the WQL parser for every query): the
rem         installer puts ExWrapper's wmiutils.dll in system32\wbem, as on XP,
rem         and registers it ---
if exist "%SystemRoot%\system32\wbem\wmiutils.dll" echo OFFCHECK-WMIUTILS-PRESENT >COM1
if not exist "%SystemRoot%\system32\wbem\wmiutils.dll" echo OFFCHECK-NO-WMIUTILS >COM1

rem --- 2. licensing state, through Office's own script and WMI provider (at most
rem        15 minutes: the script reports some failures in a message box, which
rem        //T ends with the script instead of leaving the run waiting on it).
rem        The service is demand-started, as on Windows XP (the first Office
rem        application starts it; OSPP.VBS itself only reports a stopped service),
rem        so it is started the documented way first. ---
net start osppsvc > %LOGS%\OSPPSTART.TXT 2>&1
echo OFFCHECK-OSPPSVC-START-RC=%errorlevel% >COM1
echo OFFCHECK-DSTATUS-START >COM1
cscript //nologo //T:900 "%OFFICE14%\OSPP.VBS" /dstatus > %LOGS%\DSTATUS.TXT 2>&1
echo OFFCHECK-DSTATUS-RC=%errorlevel% >COM1
rem     the script's own verdict lines, for the harness's summary
for /f "tokens=*" %%L in ('findstr /c:"ERROR CODE" /c:"LICENSE NAME" /c:"LICENSE STATUS" %LOGS%\DSTATUS.TXT') do echo OFFCHECK-DSTATUS: %%L >COM1

rem --- 3. the applications' start-up, as Explorer starts them. The first-run
rem        "Help Protect and Improve Microsoft Office" question is answered for
rem        this user beforehand, so each application opens its own window. ---
set OPTIN=%TEMP%\OFFOPTIN.REG
echo REGEDIT4> "%OPTIN%"
echo.>> "%OPTIN%"
echo [HKEY_CURRENT_USER\Software\Microsoft\Office\14.0\Common\General]>> "%OPTIN%"
echo "ShownOptIn"=dword:00000001>> "%OPTIN%"
regedit /s "%OPTIN%"
echo OFFCHECK-APPS-START >COM1
pushd "%USERPROFILE%"
%SRC%\OFFSMOKE.EXE "%OFFICE14%" > %LOGS%\OFFSMOKE.TXT
echo OFFCHECK-APPS-RC=%errorlevel% >COM1
popd

rem --- 3b. documents: Word, Excel, PowerPoint, Access and Publisher each
rem         create a document through their own automation interface, save it
rem         in the 2010 and the 97-2003 format and as PDF, and open it again;
rem         then an Excel chart and Word WordArt with a 3-D rotation
rem         (OFFDOC.VBS; the files stay in LOGS\OFFDOC). At most 15 minutes:
rem         //T ends a script that an unexpected dialog holds. ---
rem         Excel lays its pages out with the default printer's driver: on a
rem         machine without any printer its PDF export fails, on every Windows.
rem         The test machine therefore gets a printer first, as a user's has --
rem         Windows 2000's own "Generic / Text Only" driver on FILE: (from the
rem         system's driver cache) -- removed again afterwards.
echo OFFCHECK-DOCS-START >COM1
set TESTPRINTER=ExWrapper Test Printer
rundll32 printui.dll,PrintUIEntry /if /b "%TESTPRINTER%" /f %windir%\inf\ntprint.inf /r "FILE:" /m "Generic / Text Only" /q
rundll32 printui.dll,PrintUIEntry /y /n "%TESTPRINTER%" /q
if not exist %LOGS%\OFFDOC mkdir %LOGS%\OFFDOC
cscript //nologo //T:900 %SRC%\OFFDOC.VBS %LOGS%\OFFDOC > %LOGS%\OFFDOC.TXT 2>&1
echo OFFCHECK-DOCS-RC=%errorlevel% >COM1
for /f "tokens=*" %%L in ('findstr /b /c:"OFFDOC:" %LOGS%\OFFDOC.TXT') do echo %%L >COM1
rundll32 printui.dll,PrintUIEntry /dl /n "%TESTPRINTER%" /q

rem --- 4. logs ---
:logs
if not exist %LOGS%\WBEM mkdir %LOGS%\WBEM
copy /y "%SystemRoot%\system32\wbem\Logs\*.log" %LOGS%\WBEM\ >nul 2>&1
if exist "%ALLUSERSPROFILE%\Documents\DrWatson\drwtsn32.log" copy /y "%ALLUSERSPROFILE%\Documents\DrWatson\drwtsn32.log" %LOGS%\DRWTSN32.TXT >nul
cscript //nologo %SRC%\EVTDUMP.VBS Application %LOGS%\APPEVT.TXT >nul 2>&1
cscript //nologo %SRC%\EVTDUMP.VBS System %LOGS%\SYSEVT.TXT >nul 2>&1
echo OFFCHECK-EVENTS-DUMPED >COM1
echo OFFCHECK-DONE >COM1
