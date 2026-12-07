@echo off
rem ===========================================================================
rem GOFFAES2.BAT -- PROV_RSA_AES validation, run #2: deploy the trace build of
rem ExAdvapi, self-test it on the target, run the silent Office 2010 ProPlus
rem install, and collect everything a post-mortem of a failed package needs
rem onto the data drive's LOGS folder (FAT32, readable offline).
rem
rem Differences from run #1 (GOFFAES.BAT + GOFFDIAG.BAT):
rem  * ExRpcrt4 is NOT replaced by the GetProcAddress-trace build. That build
rem    keeps COM1 open inside osppsvc.exe and serial ports are exclusive, so
rem    in run #1 it silenced the provider's own trace lines in that process.
rem  * The Windows Installer logging policy ("voicewarmupx") is set, so every
rem    package -- the failing one included -- writes a full verbose log
rem    (MSI*.LOG in the installing user's %TEMP%, the service's own in
rem    %SystemRoot%\Temp); both folders are collected after setup.
rem  * The Application and System event logs are exported after setup
rem    (EVTDUMP.VBS, WMI -- built into Windows 2000).
rem Every path is derived at run time (%SystemRoot%, %SystemDrive%, %TEMP%,
rem %ALLUSERSPROFILE%, the drive holding OFF\setup.exe); nothing is assumed
rem about the language edition, the Windows folder name or the drive letters.
rem ===========================================================================
echo GAES2-START >COM1
set SRC=
for %%d in (C D E F G H) do if exist %%d:\OFF\setup.exe set SRC=%%d:
if "%SRC%"=="" echo GAES2-NO-SOURCE >COM1
if "%SRC%"=="" goto end
echo GAES2-SRC=%SRC% >COM1
set LOGS=%SRC%\LOGS
if not exist %LOGS% mkdir %LOGS%
if not exist %LOGS%\MSI mkdir %LOGS%\MSI

rem --- 1. deploy the provider (trace build). The loaded copy is renamed first
rem        (allowed for a mapped image on NTFS); processes started afterwards,
rem        osppsvc.exe included, load the new file. ---
del %SystemRoot%\system32\ExAdvapi.preaes >nul 2>&1
ren %SystemRoot%\system32\ExAdvapi.dll ExAdvapi.preaes
if errorlevel 1 echo GAES2-RENAME-FAILED >COM1
copy /y %SRC%\EXADVAES.DLL %SystemRoot%\system32\ExAdvapi.dll >nul
if errorlevel 1 echo GAES2-COPY-FAILED >COM1
if exist %SystemRoot%\system32\ExAdvapi.dll echo GAES2-DEPLOYED >COM1

rem --- 2. on-target known-answer test of the provider ---
%SRC%\AESTEST.EXE
echo GAES2-SELFTEST-RC=%errorlevel% >COM1

rem --- 3. prerequisites (as run #1, but the production ExRpcrt4 stays) ---
copy /y %SRC%\EXCCFG.EXE  %SystemDrive%\ >nul
copy /y %SRC%\EXSPOOF.EXE %SystemDrive%\ >nul
copy /y %SRC%\MSXML6.DLL  %SystemRoot%\system32\msxml6.dll >nul
copy /y %SRC%\MSXML6R.DLL %SystemRoot%\system32\msxml6r.dll >nul
regsvr32 /s %SystemRoot%\system32\msxml6.dll
net start ExW2kServiceAccountHost >nul 2>&1
echo GAES2-PREREQ-DONE >COM1

rem --- 4. Windows Installer logging policy; start from empty log folders ---
regedit /s %SRC%\MSILOG.REG
if exist "%TEMP%\MSI*.LOG" del /q "%TEMP%\MSI*.LOG"
if exist "%SystemRoot%\Temp\MSI*.LOG" del /q "%SystemRoot%\Temp\MSI*.LOG"
echo GAES2-MSILOG-POLICY-SET >COM1

rem --- 5. Office configuration: silent (setup returns an exit code instead of
rem        stopping on a modal dialog), verbose chainer log to LOGS ---
set OIC=%SystemDrive%\OIC.XML
echo ^<Configuration Product="ProPlus"^> >%OIC%
echo  ^<Display Level="none" CompletionNotice="no" SuppressModal="yes" AcceptEula="yes" /^> >>%OIC%
echo  ^<Logging Type="verbose" Path="%LOGS%" Template="OSETUP(*).txt" /^> >>%OIC%
echo  ^<INSTALLLOCATION Value="%SRC%\Microsoft Office" /^> >>%OIC%
echo  ^<Setting Id="SETUP_REBOOT" Value="Never" /^> >>%OIC%
echo ^</Configuration^> >>%OIC%
rem     loader relax + XP version presentation for the Office processes
%SystemDrive%\EXCCFG.EXE /set osppsvc.exe xpsp3 >nul 2>&1
%SystemDrive%\EXCCFG.EXE /relax osppsvc.exe >nul 2>&1
%SystemDrive%\EXCCFG.EXE /set setup.exe xpsp3 >nul 2>&1
%SystemDrive%\EXCCFG.EXE /relax setup.exe >nul 2>&1
%SystemDrive%\EXCCFG.EXE /set ose.exe xpsp3 >nul 2>&1
%SystemDrive%\EXCCFG.EXE /relax ose.exe >nul 2>&1
%SystemDrive%\EXCCFG.EXE /enable >nul 2>&1
echo GAES2-LAUNCH-SETUP >COM1
%SystemDrive%\EXSPOOF.EXE %SRC%\OFF\setup.exe /config %OIC%
echo GAES2-SETUP-RETURNED rc=%errorlevel% >COM1

rem --- 6. post-mortem: Installer logs, SPP state, event logs ---
copy /y "%TEMP%\MSI*.LOG" %LOGS%\MSI\ >nul 2>&1
copy /y "%SystemRoot%\Temp\MSI*.LOG" %LOGS%\MSI\ >nul 2>&1
dir "%TEMP%\MSI*.LOG" "%SystemRoot%\Temp\MSI*.LOG" > %LOGS%\MSILIST.TXT 2>&1
echo GAES2-MSILOGS-COPIED >COM1
regedit /e %LOGS%\SPPREG.TXT "HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\OfficeSoftwareProtectionPlatform"
regedit /e %LOGS%\OFF14REG.TXT "HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Office\14.0\Registration"
dir /s /b "%ALLUSERSPROFILE%\Microsoft\OfficeSoftwareProtectionPlatform" > %LOGS%\SPPSTORE.TXT 2>&1
cscript //nologo %SRC%\EVTDUMP.VBS Application %LOGS%\APPEVT.TXT >nul 2>&1
cscript //nologo %SRC%\EVTDUMP.VBS System %LOGS%\SYSEVT.TXT >nul 2>&1
echo GAES2-EVENTS-DUMPED >COM1
echo GAES2-DONE >COM1
:end
