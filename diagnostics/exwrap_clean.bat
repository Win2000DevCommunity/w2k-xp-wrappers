@echo off
if exist C:\WINNT\system32\ExCore.dll goto phase2
echo PH1-INSTALL-REBOOT> COM1
C:\EXWRAP\EXWRAP~1.EXE /silent /reboot
echo PH1-UNEXPECTED-RETURN=%errorlevel%> COM1
goto end
:phase2
echo PH2-BOOTED-WITH-SHIMS> COM1
C:\EXWRAP\COMPTEST.EXE
C:\EXWRAP\VERPROBE.EXE
echo PH2-DONE> COM1
:end
