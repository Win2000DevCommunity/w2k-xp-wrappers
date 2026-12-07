@echo off
rem ===========================================================================
rem GOFFAES3.BAT -- phase B of the installer-based test run (started once by
rem RunOnce after GINST.BAT's installer restart). On a machine that now runs
rem the CURRENT ExWrapper release exactly as the installer laid it down:
rem
rem   1. verify byte-for-byte that the installer deployed the current modules
rem      and tools, and that no diagnostic module of an earlier release is left;
rem   2. clean every Office/SPP artifact of earlier attempts (CLEANUP.BAT);
rem   3. DIAGNOSTIC OVERLAY, test runs only: swap in the trace build of
rem      ExAdvapi (EXADVAES.DLL), which logs the PROV_RSA_AES provider's events
rem      and every refused CryptoAPI request to COM1, and run the provider's
rem      on-target known-answer test;
rem   4. run the silent Office 2010 ProPlus install the documented way -- the
rem      INSTALLED spoof tools in %ProgramFiles%\ExWrapper (ExCompatCfg for
rem      the remembered per-program spoof, ExSpoof for the launch) -- with the
rem      Windows Installer logging policy set;
rem   5. collect the Installer logs, SPP state, services and event logs on the
rem      data disk's LOGS folder (FAT32, readable offline).
rem Every path is derived at run time (%SystemRoot%, %SystemDrive%, %TEMP%,
rem %ProgramFiles%, %ALLUSERSPROFILE%, the drives holding the payload/source).
rem ===========================================================================
echo GAES3-START >COM1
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
pushd %PAYLOAD%\tools
for %%F in (*.exe) do (fc /b "%%F" "%EXW%\%%F" >nul 2>&1 || echo GAES3-TOOL-DIFFERS %%F >COM1)
popd
for %%F in (ExRpcrt4-diag.dll ExRpcrt4-trace.dll ExRpcrt4-gpa.dll ExCompat-trace.dll) do if exist "%SystemRoot%\system32\%%F" echo GAES3-STALE-DIAGNOSTIC %%F >COM1
echo GAES3-INSTALL-VERIFIED >COM1
:verified
net start > %LOGS%\SERVICES.TXT 2>&1
regedit /e %LOGS%\EXWREG.TXT "HKEY_LOCAL_MACHINE\SOFTWARE\ExWrapper"

rem --- 2. clean Office/SPP state from earlier attempts; empty the Application
rem        and System event logs (a full Windows 2000 log silently drops new
rem        events, which would hide the run's own) ---
call %SRC%\CLEANUP.BAT
cscript //nologo %SRC%\EVTDUMP.VBS /clear Application >nul 2>&1
cscript //nologo %SRC%\EVTDUMP.VBS /clear System >nul 2>&1

rem --- 3. diagnostic overlay (diagnostic runs only): the trace build of ExAdvapi
rem        is swapped in only when it is staged on the data disk (EXADVAES.DLL);
rem        an acceptance run leaves the installer's own ExAdvapi untouched ---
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

rem --- 4. MSXML 6.0 (idempotent), Installer logging policy, Office config ---
copy /y %SRC%\MSXML6.DLL  %SystemRoot%\system32\msxml6.dll >nul
copy /y %SRC%\MSXML6R.DLL %SystemRoot%\system32\msxml6r.dll >nul
regsvr32 /s %SystemRoot%\system32\msxml6.dll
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

rem --- 5. post-mortem: Installer logs, SPP state, event logs ---
copy /y "%TEMP%\MSI*.LOG" %LOGS%\MSI\ >nul 2>&1
copy /y "%SystemRoot%\Temp\MSI*.LOG" %LOGS%\MSI\ >nul 2>&1
dir "%TEMP%\MSI*.LOG" "%SystemRoot%\Temp\MSI*.LOG" > %LOGS%\MSILIST.TXT 2>&1
echo GAES3-MSILOGS-COPIED >COM1
regedit /e %LOGS%\SPPREG.TXT "HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\OfficeSoftwareProtectionPlatform"
regedit /e %LOGS%\OFF14REG.TXT "HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Office\14.0\Registration"
dir /s /b "%ALLUSERSPROFILE%\Microsoft\OfficeSoftwareProtectionPlatform" > %LOGS%\SPPSTORE.TXT 2>&1
if exist "%SystemRoot%\Debug\UserMode\userenv.log" copy /y "%SystemRoot%\Debug\UserMode\userenv.log" %LOGS%\USERENV.TXT >nul
regedit /e %LOGS%\PROFLIST.TXT "HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList"
cscript //nologo %SRC%\EVTDUMP.VBS Application %LOGS%\APPEVT.TXT >nul 2>&1
cscript //nologo %SRC%\EVTDUMP.VBS System %LOGS%\SYSEVT.TXT >nul 2>&1
echo GAES3-EVENTS-DUMPED >COM1
rem --- 6. licensing state through Office's own script (needs the SPP WMI provider
rem        that InstallOSppMof registers); only when Office is installed ---
set OSPPVBS=%SRC%\Microsoft Office\Office14\OSPP.VBS
if not exist "%OSPPVBS%" echo GAES3-NO-OSPPVBS >COM1
if not exist "%OSPPVBS%" goto done
echo GAES3-DSTATUS-START >COM1
cscript //nologo "%OSPPVBS%" /dstatus > %LOGS%\DSTATUS.TXT 2>&1
echo GAES3-DSTATUS-RC=%errorlevel% >COM1
:done
echo GAES3-DONE >COM1
:end
