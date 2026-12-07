@echo off
echo MSITEST-START> COM1
C:\MSIVER.EXE
msiexec /regserver
echo REGSERVER-DONE> COM1
net start MSIServer
msiexec /i C:\WEBFLDRS.MSI /qn /l*v C:\MSILOG.TXT
echo MSI-INSTALL-EXIT=%errorlevel%> COM1
echo MSITEST-DONE> COM1
