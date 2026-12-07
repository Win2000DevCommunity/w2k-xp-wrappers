@echo off
echo GOFFICE-START >COM1
set SRC=
for %%d in (C D E F G H) do if exist %%d:\OFF\setup.exe set SRC=%%d:
if "%SRC%"=="" echo GOFFICE-NO-SOURCE >COM1
if "%SRC%"=="" goto end
echo GOFFICE-SRC=%SRC% >COM1
rem --- deploy the GPA-trace build of ExRpcrt4 to log every dynamic API the SPP engine
rem     resolves, flagging any that come back 0 (absent on W2K) on the pkeyconfig load
rem     path that leaves the product-config collection empty (Error 25004). A loaded DLL
rem     is locked against overwrite but NOT against rename on W2K, so rename the current
rem     copy aside first, then drop ours in; osppsvc demand-starts afterward and maps the
rem     new file. In-memory/registry/file staging only -- no binary is patched. ---
del %SystemRoot%\system32\ExRpcrt4.gpabak >nul 2>&1
ren %SystemRoot%\system32\ExRpcrt4.dll ExRpcrt4.gpabak >nul 2>&1
copy /y %SRC%\EXRPCGPA.DLL %SystemRoot%\system32\ExRpcrt4.dll >COM1 2>&1
echo GOFFICE-GPASWAP-rc=%errorlevel% >COM1
copy /y %SRC%\EXCCFG.EXE   C:\ >nul
copy /y %SRC%\EXSPOOF.EXE  C:\ >nul
copy /y %SRC%\SVCTOK.EXE   C:\ >nul
rem --- register MSXML 6.0 (required Office prerequisite) ---
copy /y %SRC%\MSXML6.DLL  %SystemRoot%\system32\msxml6.dll >nul
copy /y %SRC%\MSXML6R.DLL %SystemRoot%\system32\msxml6r.dll >nul
regsvr32 /s %SystemRoot%\system32\msxml6.dll
echo GOFFICE-MSXML6-DONE >COM1
rem --- ensure the always-up account service (installed by ExWrapperSetup) is running ---
net start ExW2kServiceAccountHost >COM1 2>&1
echo GOFFICE-SVC-CHECK >COM1
rem --- Office config ---
echo ^<Configuration Product="ProPlus"^> >C:\OIC.XML
echo  ^<Display Level="none" CompletionNotice="yes" SuppressModal="yes" AcceptEula="yes" /^> >>C:\OIC.XML
echo  ^<Logging Type="verbose" Path="C:\" Template="OfficeSetup(*).txt" /^> >>C:\OIC.XML
echo  ^<INSTALLLOCATION Value="%SRC%\Microsoft Office" /^> >>C:\OIC.XML
echo  ^<Setting Id="SETUP_REBOOT" Value="Never" /^> >>C:\OIC.XML
echo ^</Configuration^> >>C:\OIC.XML
rem --- loader relax + XP version spoof for the SPP service, setup, and ose ---
rem osppsvc.exe (Office Software Protection) validates the product key. It is a
rem demand-started service, NOT a child of setup, so it inherits neither setup's
rem _COMPAT_VER_NNN environment spoof nor setup's patched PEB. It therefore needs
rem its OWN compatibility entry: /set gives ExCompat (resident via AppInit_DLLs,
rem which osppsvc loads through user32) the version to stamp into osppsvc's PEB,
rem so osppsvc's GetVersionEx reports Windows XP -- the version the SPP product-
rem config loader expects. Without it the loader yields an EMPTY product-config
rem set on bare W2K 5.0 and setup fails at "Installing PIDKEY" with error 25004.
rem /relax passes the XP-subsystem loader gate so the SCM will start it at all.
C:\EXCCFG.EXE /set osppsvc.exe xpsp3 >COM1 2>&1
C:\EXCCFG.EXE /relax osppsvc.exe >COM1 2>&1
C:\EXCCFG.EXE /set setup.exe xpsp3 >COM1 2>&1
C:\EXCCFG.EXE /relax setup.exe >COM1 2>&1
C:\EXCCFG.EXE /set ose.exe xpsp3 >COM1 2>&1
C:\EXCCFG.EXE /relax ose.exe >COM1 2>&1
C:\EXCCFG.EXE /enable >COM1 2>&1
rem --- dump resident registration + all saved compatibility entries so the
rem     serial log confirms osppsvc.exe now carries an XP version entry ---
C:\EXCCFG.EXE /status >COM1 2>&1
echo GOFFICE-LAUNCH-SETUP >COM1
C:\EXSPOOF.EXE %SRC%\OFF\setup.exe /config C:\OIC.XML
echo GOFFICE-SETUP-RETURNED rc=%errorlevel% >COM1
echo GOFFICE-EXTRACT-DIAG >COM1
mkdir %SRC%\DIAG >nul 2>&1
del /q %SRC%\DIAG\*.* >nul 2>&1
copy /y C:\OfficeSetup*.txt %SRC%\DIAG\ >COM1 2>&1
regedit /e %SRC%\DIAG\SPP.REG "HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\OfficeSoftwareProtectionPlatform"
dir /s "%ALLUSERSPROFILE%\Microsoft\OfficeSoftwareProtectionPlatform" >%SRC%\DIAG\SPPDIR.TXT 2>&1
echo GOFFICE-EXTRACT-DONE >COM1
:end
