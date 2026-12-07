@echo off
if exist C:\EXWRAP\PH2.TXT goto phase2
echo PH1-INSTALL-START> COM1
C:\EXWRAP\EXWRAP~1.EXE /silent
echo PH1-EXIT=%errorlevel%> COM1
echo marker> C:\EXWRAP\PH2.TXT
echo PH1-DONE-REBOOT-PENDING> COM1
goto end
:phase2
echo PH2-BOOTED-WITH-SHIMS> COM1
C:\EXWRAP\COMPTEST.EXE
C:\EXWRAP\VERPROBE.EXE
echo PH2-DONE> COM1
:end
