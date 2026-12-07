@echo off
echo GDIAG-START >COM1
set SRC=
for %%d in (C D E F G H) do if exist %%d:\OFF\setup.exe set SRC=%%d:
if "%SRC%"=="" echo GDIAG-NO-SOURCE >COM1
if "%SRC%"=="" goto end
echo GDIAG-SRC=%SRC% >COM1
rem --- same prerequisite setup as GOFF4 (GPA-trace ExRpcrt4, MSXML6, account host) ---
del %SystemRoot%\system32\ExRpcrt4.gpabak >nul 2>&1
ren %SystemRoot%\system32\ExRpcrt4.dll ExRpcrt4.gpabak >nul 2>&1
copy /y %SRC%\EXRPCGPA.DLL %SystemRoot%\system32\ExRpcrt4.dll >nul 2>&1
copy /y %SRC%\EXCCFG.EXE   C:\ >nul
copy /y %SRC%\EXSPOOF.EXE  C:\ >nul
copy /y %SRC%\MSXML6.DLL  %SystemRoot%\system32\msxml6.dll >nul
copy /y %SRC%\MSXML6R.DLL %SystemRoot%\system32\msxml6r.dll >nul
regsvr32 /s %SystemRoot%\system32\msxml6.dll
net start ExW2kServiceAccountHost >nul 2>&1
echo GDIAG-PREREQ-DONE >COM1
rem --- Office config: SILENT (Display None, so setup RETURNS an exit code instead of
rem     hanging on the modal 25004 dialog) and verbose logging to E: (FAT, readable
rem     offline so we can mine CAInstallSppPlugin / CAInstallLicenses results). ---
if not exist E:\LOGS mkdir E:\LOGS
echo ^<Configuration Product="ProPlus"^> >C:\OIC.XML
echo  ^<Display Level="none" CompletionNotice="no" SuppressModal="yes" AcceptEula="yes" /^> >>C:\OIC.XML
echo  ^<Logging Type="verbose" Path="E:\LOGS" Template="OSETUP(*).txt" /^> >>C:\OIC.XML
echo  ^<INSTALLLOCATION Value="%SRC%\Microsoft Office" /^> >>C:\OIC.XML
echo  ^<Setting Id="SETUP_REBOOT" Value="Never" /^> >>C:\OIC.XML
echo ^</Configuration^> >>C:\OIC.XML
rem --- loader relax + XP version spoof (same as GOFF4) ---
C:\EXCCFG.EXE /set osppsvc.exe xpsp3 >nul 2>&1
C:\EXCCFG.EXE /relax osppsvc.exe >nul 2>&1
C:\EXCCFG.EXE /set setup.exe xpsp3 >nul 2>&1
C:\EXCCFG.EXE /relax setup.exe >nul 2>&1
C:\EXCCFG.EXE /set ose.exe xpsp3 >nul 2>&1
C:\EXCCFG.EXE /relax ose.exe >nul 2>&1
C:\EXCCFG.EXE /enable >nul 2>&1
echo GDIAG-LAUNCH-SETUP >COM1
C:\EXSPOOF.EXE %SRC%\OFF\setup.exe /config C:\OIC.XML
echo GDIAG-SETUP-RETURNED rc=%errorlevel% >COM1
rem ====================================================================================
rem POST-MORTEM: capture the SPP registration + licensing state to E: (FAT) so it can be
rem read offline. This answers the fork in the 25004 diagnosis:
rem   * Plugins key POPULATED  -> CAInstallSppPlugin registered the Office SPP plugin, so
rem       the empty product-config collection is a LOAD/timing bug (H1/H2).
rem   * Plugins key EMPTY       -> CAInstallSppPlugin did not register the plugin on W2K
rem       (H3); there is simply nothing for osppsvc to enumerate.
rem regedit /e is built into Windows 2000 (no Resource Kit needed).
rem ====================================================================================
echo GDIAG-DUMP-REG >COM1
regedit /e E:\LOGS\SPPREG.TXT "HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\OfficeSoftwareProtectionPlatform"
regedit /e E:\LOGS\OFF14REG.TXT "HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Office\14.0\Registration"
rem --- the SPP token/config store lives under %ALLUSERSPROFILE%; list it so we can see
rem     whether pkeyconfig/tokens landed (dir, runtime-derived path -- never hardcoded) ---
dir /s /b "%ALLUSERSPROFILE%\Microsoft\OfficeSoftwareProtectionPlatform" > E:\LOGS\SPPSTORE.TXT 2>&1
echo GDIAG-DONE >COM1
:end
