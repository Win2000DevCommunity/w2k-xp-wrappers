@echo off
if exist C:\MSIRES.TXT goto done
msiexec /regserver
net start MSIServer
msiexec /i C:\WEBFLDRS.MSI /qn /l*v C:\MSILOG.TXT
echo EXIT=%errorlevel%> C:\MSIRES.TXT
echo MSITEST-DONE-FILE> COM1
:done
