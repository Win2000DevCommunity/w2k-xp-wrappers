@echo off
if exist C:\MSIRES.TXT goto done
if exist C:\PH1DONE.TXT goto phase2
echo CLEAN> COM1
C:\EXWRAP\CLEARPFRO.EXE
echo done> C:\PH1DONE.TXT
C:\EXWRAP\EXWRAP~1.EXE /silent /reboot
goto done
:phase2
echo PH2> COM1
C:\EXWRAP\MSIVER.EXE
C:\EXWRAP\COMPTEST.EXE
msiexec /regserver
net start MSIServer
msiexec /i C:\WEBFLDRS.MSI /qn /l*v C:\MSILOG2.TXT
echo EXIT=%errorlevel%> C:\MSIRES.TXT
echo PH2-DONE> COM1
:done
