@echo off
if exist C:\WINNT\system32\ExCore.dll goto phase2
echo PH1-INSTALL-REBOOT> COM1
C:\EXWRAP\EXWRAP~1.EXE /silent /reboot
echo PH1-UNEXPECTED=%errorlevel%> COM1
goto end
:phase2
echo PH2-BOOTED> COM1
C:\EXWRAP\MSIVER.EXE
echo PH2-REGSERVER> COM1
msiexec /regserver
echo PH2-RUN-INSTALL> COM1
msiexec /i C:\WEBFLDRS.MSI /qn
echo PH2-MSI-EXIT=%errorlevel%> COM1
echo PH2-DONE> COM1
:end
